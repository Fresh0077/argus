#!/usr/bin/env bash
# 一键启动 ARGUS 前端与后端（开发模式）。
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if command -v python >/dev/null 2>&1; then
  PYTHON_BIN=python
elif command -v python3 >/dev/null 2>&1; then
  PYTHON_BIN=python3
else
  echo "未找到 python / python3。请先安装 Python 3.11+。" >&2
  exit 1
fi
command -v node >/dev/null 2>&1 || { echo "未找到 node。请先安装 Node.js 20.19+ 或 22.12+。" >&2; exit 1; }
command -v npm >/dev/null 2>&1 || { echo "未找到 npm。请先安装 npm 10+。" >&2; exit 1; }

VENV="$ROOT/backend/.venv"
if [ -x "$VENV/Scripts/python.exe" ]; then
  PY="$VENV/Scripts/python.exe"
elif [ -x "$VENV/bin/python" ]; then
  PY="$VENV/bin/python"
else
  echo "[setup] 创建后端虚拟环境 backend/.venv ..."
  "$PYTHON_BIN" -m venv "$VENV"
  if [ -x "$VENV/Scripts/python.exe" ]; then
    PY="$VENV/Scripts/python.exe"
  else
    PY="$VENV/bin/python"
  fi
fi

REQ="$ROOT/backend/requirements.txt"
MARKER="$VENV/.argus-requirements.sha256"
REQ_HASH="$("$PYTHON_BIN" -c "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())" "$REQ")"
INSTALLED_HASH="$(cat "$MARKER" 2>/dev/null || true)"
if [ "$INSTALLED_HASH" != "$REQ_HASH" ]; then
  echo "[setup] 安装后端依赖 ..."
  "$PY" -m pip install --upgrade pip
  "$PY" -m pip install -r "$REQ"
  printf '%s\n' "$REQ_HASH" > "$MARKER"
else
  echo "[setup] 后端依赖已就绪"
fi

if [ ! -f "$ROOT/.env" ]; then
  cp "$ROOT/.env.example" "$ROOT/.env"
  echo "[setup] 已从 .env.example 创建 .env"
fi

if grep -Eq '^LLM_ENABLED=[[:space:]]*true' "$ROOT/.env"; then
  echo "[info] LLM_ENABLED=true：扫描与审计会调用配置的模型服务。"
else
  echo "[info] LLM_ENABLED=false：可以浏览界面与特征提取，但不会产生候选发现。"
  echo "       需要完整演示时，请在 .env 中配置 LLM_* 后重启。"
fi

if [ ! -d "$ROOT/frontend/node_modules" ]; then
  echo "[setup] 安装前端依赖 ..."
  (cd "$ROOT/frontend" && npm install)
else
  echo "[setup] 前端依赖已就绪"
fi

echo "[start] 启动后端 http://127.0.0.1:8000 ..."
"$PY" -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000 &
BACKEND_PID=$!

cleanup() {
  if kill -0 "$BACKEND_PID" 2>/dev/null; then
    echo "[stop] 停止后端 ..."
    kill "$BACKEND_PID" 2>/dev/null || true
    wait "$BACKEND_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT INT TERM

READY=0
for _ in $(seq 1 60); do
  if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
    echo "后端进程已退出。请检查 8000 端口是否被占用，或查看上方错误。" >&2
    exit 1
  fi
  if curl -fsS --max-time 2 http://127.0.0.1:8000/api/v1/health >/dev/null 2>&1; then
    READY=1
    break
  fi
  sleep 1
done
if [ "$READY" -ne 1 ]; then
  echo "后端健康检查超时（60 秒）。请检查 Python 依赖与日志。" >&2
  exit 1
fi

echo "[start] 后端已就绪"
echo "[start] 启动前端 http://localhost:5173 ..."
echo "按 Ctrl+C 停止。"
cd "$ROOT/frontend"
npm run dev