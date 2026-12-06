// @vitest-environment jsdom
import { webcrypto, createHash } from 'node:crypto';
import { act, cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react';
import { App as AntApp, ConfigProvider } from 'antd';
import { afterEach, beforeAll, expect, it, vi } from 'vitest';
import AppHeader from '../src/components/AppHeader';
import RepairDiffView from '../src/components/RepairDiffView';
import RequestAuditPage from '../src/pages/RequestAuditPage';
import * as api from '../src/services/apiClient';
import type { HistoryDetail, HistoryItem } from '../src/types/history';
import NoFindingsNotice from '../src/components/NoFindingsNotice';
import type { RequestAuditResponse } from '../src/types/requestAudit';

vi.mock('../src/services/apiClient', async (importOriginal) => ({
  ...(await importOriginal<typeof import('../src/services/apiClient')>()),
  previewRequestAudit: vi.fn(),
  auditHttpRequest: vi.fn(),
  checkHealth: vi.fn(),
  listHistory: vi.fn(),
  getHistory: vi.fn(),
}));

beforeAll(() => {
  Object.defineProperty(window, 'matchMedia', { value: (media: string) => ({
    matches: false, media, addListener() {}, removeListener() {},
    addEventListener() {}, removeEventListener() {},
  }) });
  // jsdom 没有伪元素的布局测量。antd 这里只读取滚动条宽度。
  const computedStyle = window.getComputedStyle.bind(window);
  window.getComputedStyle = (element) => computedStyle(element);
});

afterEach(() => {
  cleanup();
  vi.resetAllMocks();
  vi.unstubAllGlobals();
});

const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
const raw = 'GET / HTTP/1.1\n\n';
const preview: RequestAuditResponse = {
  audit_id: 'sample-id', status: 'partial', preview_only: true, edited: false,
  parsed: { method: 'GET', path: '/', target: '/', http_version: 'HTTP/1.1', scheme: null,
    header_count: 0, headers: [], parameter_count: 0, parameters: [], cookie_count: 0,
    body: { kind: 'none', content_type: null, length: 0, line_start: null }, line_count: 2 },
  redacted_request: raw, preview_fingerprint: createHash('sha256').update(raw).digest('hex'),
  redaction: { redacted_count: 0, categories: [] }, findings: [],
  summary: { total_findings: 0, severity_counts: counts, source_counts: {} },
  analyzer_status: [], duration_ms: 1, llm_invoked: false, llm_input: null, history_status: null, disclaimer: '人工复核',
};

async function openPreview() {
  vi.mocked(api.previewRequestAudit).mockResolvedValue(preview);
  render(<RequestAuditPage />);
  fireEvent.change(screen.getByLabelText('原始 HTTP 请求报文'), { target: { value: raw } });
  fireEvent.click(screen.getByRole('button', { name: /预览脱敏结果/ }));
  return screen.findByLabelText('脱敏预览，可编辑');
}

it('confirms the preview and uses the server fingerprint for an unchanged draft', async () => {
  vi.stubGlobal('crypto', {});
  vi.mocked(api.auditHttpRequest).mockResolvedValue({ ...preview, preview_only: false });
  await openPreview();
  expect(api.auditHttpRequest).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole('button', { name: /确认发送/ }));
  await screen.findByText('本次没有调用模型。');
  expect(api.auditHttpRequest).toHaveBeenCalledWith(expect.objectContaining({
    confirm_send: true, preview_fingerprint: preview.preview_fingerprint, redacted_request: undefined,
  }), expect.anything());
  expect(screen.queryByText(/未发现|实际发送/)).toBeNull();
});

it('retains the edited preview on a failed confirmation and resubmits the exact draft', async () => {
  vi.stubGlobal('crypto', webcrypto);
  const edited = raw.replace('/', '/reviewed');
  vi.mocked(api.auditHttpRequest).mockRejectedValueOnce(new Error('offline'))
    .mockResolvedValueOnce({ ...preview, status: 'completed', preview_only: false,
      edited: true, llm_invoked: true, redacted_request: edited });
  const editor = await openPreview();
  fireEvent.change(editor, { target: { value: edited } });
  fireEvent.click(screen.getByRole('button', { name: /确认发送/ }));
  const retained = await screen.findByLabelText<HTMLTextAreaElement>('脱敏预览，可编辑');
  expect(retained.value).toBe(edited);
  await screen.findByRole('alert');
  fireEvent.click(screen.getByRole('button', { name: /确认发送/ }));
  await screen.findByText('模型已完成审计。');
  expect(api.auditHttpRequest).toHaveBeenCalledTimes(2);
  expect(api.auditHttpRequest).toHaveBeenLastCalledWith(expect.objectContaining({
    redacted_request: edited, preview_fingerprint: createHash('sha256').update(edited).digest('hex'),
  }), expect.anything());
});

it('can reopen history while a closed detail request is still settling', async () => {
  vi.mocked(api.checkHealth).mockResolvedValue({ status: 'ok', service: 'ARGUS', version: 'test', environment: 'test' });
  const item: HistoryItem = {
    scan_id: 'a'.repeat(32), filename: 'sample.py', language: 'python', status: 'partial',
    created_at: '2026-01-01T00:00:00Z', duration_ms: 2, source_encoding: null,
    total_findings: 0, severity_counts: counts, source_counts: {},
  };
  vi.mocked(api.listHistory).mockResolvedValue({
    enabled: true, total: 1, page: 1, page_size: 20, total_pages: 1, items: [item],
  });
  let finish!: (detail: HistoryDetail) => void;
  vi.mocked(api.getHistory).mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  render(<ConfigProvider theme={{ token: { motion: false } }}><AntApp><AppHeader /></AntApp></ConfigProvider>);
  const open = screen.getByRole('button', { name: /扫描历史/ });
  fireEvent.click(open);
  fireEvent.click((await screen.findAllByText(/^详\s*情$/))[0]);
  await screen.findByText('正在读取历史详情…');
  fireEvent.click(screen.getByLabelText('Close'));
  expect(vi.mocked(api.getHistory).mock.calls[0][1]?.signal?.aborted).toBe(true);
  fireEvent.click(open);
  await act(async () => finish({ ...item, findings: [], analyzer_status: [] }));
  await waitFor(() => expect(api.listHistory).toHaveBeenCalledTimes(2));
  expect((await screen.findAllByText('sample.py')).length).toBeGreaterThan(0);
  expect(screen.queryByText('正在读取历史详情…')).toBeNull();
  expect(screen.queryByText('返回列表')).toBeNull();
}, 15000);

it('returns to the source tab after closing a scan detail', async () => {
  vi.mocked(api.checkHealth).mockResolvedValue({ status: 'ok', service: 'ARGUS', version: 'test', environment: 'test' });
  const item: HistoryItem = {
    scan_id: 'b'.repeat(32), filename: 'sample.py', language: 'python', status: 'partial',
    created_at: '2026-01-01T00:00:00Z', duration_ms: 2, source_encoding: null,
    total_findings: 0, severity_counts: counts, source_counts: {},
  };
  vi.mocked(api.listHistory).mockResolvedValue({
    enabled: true, total: 1, page: 1, page_size: 20, total_pages: 1, items: [item],
  });
  vi.mocked(api.getHistory).mockResolvedValue({ ...item, findings: [], analyzer_status: [] });

  render(<ConfigProvider theme={{ token: { motion: false } }}><AntApp><AppHeader /></AntApp></ConfigProvider>);
  fireEvent.click(screen.getByRole('button', { name: /扫描历史/ }));
  fireEvent.click((await screen.findAllByText(/^详\s*情$/))[0]);
  await screen.findByText('返回列表');
  fireEvent.click(screen.getByRole('button', { name: /返回列表/ }));
  await waitFor(() => {
    expect(screen.getByRole('tab', { name: '源码扫描', selected: true })).toBeTruthy();
  });
}, 15000);

it('shows diff hunk locations in original document coordinates', () => {
  const { container } = render(<RepairDiffView
    diff={'--- original\n+++ patch\n@@ -1 +1 @@\n-old\n+new'} excerptStart={37} />);
  expect(container.querySelector('.repair-diff__line--removed')?.textContent).toBe('37-old');
  expect(container.querySelector('.repair-diff__line--added')?.textContent).toBe('37+new');
});

it('distinguishes feature-only scans from an empty successful model result', () => {
  const status = { name: 'llm' as const, state: 'skipped' as const, findings_count: 0,
    duration_ms: null, reason: '本次请求未启用 LLM 分析。' };
  const view = render(<NoFindingsNotice statuses={[status]} />);
  expect(screen.getByText('本次没有可用的 LLM 审计结果')).toBeTruthy();
  expect(screen.queryByText(/未报告候选问题/)).toBeNull();
  view.rerender(<NoFindingsNotice statuses={[{ ...status, state: 'success', reason: null }]} />);
  expect(screen.getByText(/模型在本次输入范围内未报告候选问题/)).toBeTruthy();
});
