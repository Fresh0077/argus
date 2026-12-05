"""HTTP 请求包审计历史与报告的测试。

覆盖：写入、列表、详情、删除、报告、不存原始报文、历史关闭与旧库升级。
所有模型调用使用假实现，不访问网络。
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr

from app.analyzers.http_request.detector import RequestLlmOutcome
from app.core.config import settings
from app.main import app
from app.schemas.enums import AnalyzerState, FindingSource, Severity
from app.schemas.finding import Finding
from app.schemas.scan import ModelInputCoverage
from app.services import request_audit_service

client = TestClient(app)

AUDIT_URL = "/api/v1/audit/request"
HISTORY_URL = "/api/v1/audit/request/history"

RAW = (
    "POST /login?next=/home&token=demo-secret-token HTTP/1.1\n"
    "Host: example.com\n"
    "Cookie: session=demo-session\n"
    "\n"
)
SECRET = "demo-secret-token"
REDACTED = "<REDACTED>"


@pytest.fixture
def history_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setattr(settings, "history_enabled", True)
    path = tmp_path / "history" / "argus_history.db"
    monkeypatch.setattr(settings, "history_db_path", str(path))
    monkeypatch.setattr(settings, "llm_enabled", True)
    monkeypatch.setattr(settings, "llm_base_url", "https://llm.test/v1")
    monkeypatch.setattr(settings, "llm_api_key", SecretStr("test-key"))
    monkeypatch.setattr(settings, "llm_model", "test-model")
    return path


def make_finding() -> Finding:
    return Finding(
        id="llm-request-1",
        title="敏感信息出现在 URL",
        vulnerability_type="sensitive_data_in_url",
        severity=Severity.HIGH,
        description="查询参数携带令牌。",
        evidence="POST /login?next=/home&token=<REDACTED> HTTP/1.1",
        line_start=1,
        line_end=1,
        recommendation="改用请求体或认证头。",
        confidence=0.8,
        source=FindingSource.LLM,
        rule_id="llm.request.sensitive_data_in_url",
        cwe_id="CWE-598",
    )


def fake_detect(redacted_request: str, **meta: object) -> RequestLlmOutcome:
    lines = redacted_request.splitlines()
    return RequestLlmOutcome(
        state=AnalyzerState.SUCCESS,
        findings=[make_finding()],
        coverage=ModelInputCoverage(total_lines=len(lines), included_lines=len(lines)),
        attempted=True,
    )


def run_audit(raw: str = RAW) -> dict:
    preview = client.post(AUDIT_URL, json={"raw_request": raw, "preview_only": True})
    assert preview.status_code == 200
    body = preview.json()
    response = client.post(
        AUDIT_URL,
        json={
            "raw_request": raw,
            "confirm_send": True,
            "preview_fingerprint": body["preview_fingerprint"],
        },
    )
    assert response.status_code == 200
    return response.json()


def test_round_trip_save_list_detail_delete(
    history_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(request_audit_service, "detect_request_llm_findings", fake_detect)

    body = run_audit()
    assert body["history_status"] == "saved"
    audit_id = body["audit_id"]

    listing = client.get(HISTORY_URL)
    assert listing.status_code == 200
    listed = listing.json()
    assert listed["enabled"] is True
    assert listed["total"] == 1
    assert listed["items"][0]["audit_id"] == audit_id
    assert listed["items"][0]["method"] == "POST"
    assert listed["items"][0]["path"] == "/login"
    assert listed["items"][0]["redaction_count"] >= 1
    assert "findings" not in listed["items"][0]

    detail = client.get(f"{HISTORY_URL}/{audit_id}")
    assert detail.status_code == 200
    detail_body = detail.json()
    assert len(detail_body["findings"]) == 1
    assert detail_body["analyzer_status"]

    deleted = client.delete(f"{HISTORY_URL}/{audit_id}")
    assert deleted.status_code == 204
    assert client.get(f"{HISTORY_URL}/{audit_id}").status_code == 404
    assert client.delete(f"{HISTORY_URL}/{audit_id}").status_code == 404


def test_preview_is_not_saved(
    history_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(request_audit_service, "detect_request_llm_findings", fake_detect)
    preview = client.post(AUDIT_URL, json={"raw_request": RAW, "preview_only": True})
    assert preview.status_code == 200
    assert preview.json()["history_status"] is None
    assert client.get(HISTORY_URL).json()["total"] == 0


def test_database_does_not_store_raw_request(
    history_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(request_audit_service, "detect_request_llm_findings", fake_detect)
    run_audit()

    with sqlite3.connect(history_db) as connection:
        dumped = "\n".join(
            str(row)
            for row in connection.execute("SELECT * FROM request_audit_history")
        )
        columns = {
            row[1]
            for row in connection.execute("PRAGMA table_info(request_audit_history)")
        }

    assert SECRET not in dumped
    assert "raw_request" not in columns
    assert "redacted_request" not in columns


def test_report_json_and_markdown(
    history_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(request_audit_service, "detect_request_llm_findings", fake_detect)
    audit_id = run_audit()["audit_id"]

    json_report = client.get(f"{HISTORY_URL}/{audit_id}/report?format=json")
    assert json_report.status_code == 200
    assert "attachment" in json_report.headers["content-disposition"]
    payload = json.loads(json_report.text)
    assert payload["kind"] == "request_audit"
    assert payload["audit"]["audit_id"] == audit_id
    assert payload["audit"]["method"] == "POST"
    assert payload["audit"]["redaction_count"] >= 1
    assert payload["findings"][0]["evidence"].count(REDACTED) == 1
    assert SECRET not in json_report.text

    markdown = client.get(f"{HISTORY_URL}/{audit_id}/report?format=markdown")
    assert markdown.status_code == 200
    assert markdown.headers["x-content-type-options"] == "nosniff"
    assert "ARGUS HTTP 请求包审计报告" in markdown.text
    assert "敏感信息出现在 URL" in markdown.text
    assert SECRET not in markdown.text


def test_history_disabled(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(settings, "history_enabled", False)
    monkeypatch.setattr(request_audit_service, "detect_request_llm_findings", fake_detect)

    body = run_audit()
    assert body["history_status"] == "disabled"

    listing = client.get(HISTORY_URL)
    assert listing.status_code == 200
    assert listing.json()["enabled"] is False
    assert listing.json()["items"] == []

    missing = client.get(f"{HISTORY_URL}/{'0' * 16}")
    assert missing.status_code == 503


def test_unknown_audit_id_is_not_found(history_db: Path) -> None:
    response = client.get(f"{HISTORY_URL}/{'0' * 16}")
    assert response.status_code == 404
    assert response.json()["error"]["code"] == "history_not_found"


def test_version_one_database_is_upgraded(
    history_db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    history_db.parent.mkdir(parents=True, exist_ok=True)
    with sqlite3.connect(history_db) as connection:
        connection.execute(
            "CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)"
        )
        connection.execute(
            "INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1')"
        )
        connection.commit()

    monkeypatch.setattr(request_audit_service, "detect_request_llm_findings", fake_detect)
    body = run_audit()
    assert body["history_status"] == "saved"

    with sqlite3.connect(history_db) as connection:
        version = connection.execute(
            "SELECT value FROM schema_meta WHERE key = 'schema_version'"
        ).fetchone()[0]
    assert version == "2"