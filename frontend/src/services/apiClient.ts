import type {
  HistoryDetail,
  HistoryListResponse,
} from '../types/history';
import type { RepairRequest, RepairSuggestion } from '../types/repair';
import type {
  RequestHistoryDetail,
  RequestHistoryListResponse,
} from '../types/requestHistory';
import type { ReportFormat } from '../types/report';
import type {
  RequestAuditRequest,
  RequestAuditResponse,
} from '../types/requestAudit';
import type {
  ApiErrorBody,
  ErrorDetail,
  HealthResponse,
  ScanRequest,
  ScanResponse,
} from '../types/scan';
import { apiUrl } from './apiConfig';

/**
 * 统一 API 客户端。
 *
 * 所有请求都从这里发出，组件不直接调用 `fetch`。这里只做三件事：
 * 拼接地址、把网络与 HTTP 失败收敛成结构化错误、解析 JSON。
 * 不读取、不保存任何密钥。
 */

export type ApiErrorKind = 'http' | 'network' | 'timeout' | 'aborted' | 'invalid_response';

interface ApiErrorOptions {
  status?: number;
  code?: string;
  details?: ErrorDetail[];
}

export class ApiError extends Error {
  readonly kind: ApiErrorKind;
  readonly status: number | undefined;
  readonly code: string | undefined;
  readonly details: ErrorDetail[];

  constructor(kind: ApiErrorKind, message: string, options: ApiErrorOptions = {}) {
    super(message);
    this.name = 'ApiError';
    this.kind = kind;
    this.status = options.status;
    this.code = options.code;
    this.details = options.details ?? [];
  }
}

/** 后端扫描本身有总时限，前端留出余量后再超时。 */
const DEFAULT_TIMEOUT_MS = 90_000;

const BACKEND_UNREACHABLE_MESSAGE =
  '无法连接后端分析服务。请确认后端已启动（默认 http://127.0.0.1:8000），开发模式下还需确认 Vite 代理目标一致。';

interface RequestOptions {
  method: 'GET' | 'POST' | 'DELETE';
  body?: BodyInit;
  headers?: Record<string, string>;
  signal?: AbortSignal;
  timeoutMs?: number;
  /** 允许空响应体（例如 DELETE 的 204），此时返回 undefined。 */
  allowEmpty?: boolean;
}

interface LinkedController {
  signal: AbortSignal;
  timedOut: () => boolean;
  cleanup: () => void;
}

/** 把调用方的取消信号与前端超时合并到一个 AbortController。 */
function createLinkedController(
  callerSignal: AbortSignal | undefined,
  timeoutMs: number,
): LinkedController {
  const controller = new AbortController();
  let timedOut = false;

  const timeoutId = window.setTimeout(() => {
    timedOut = true;
    controller.abort();
  }, timeoutMs);

  const handleCallerAbort = () => controller.abort();
  if (callerSignal) {
    if (callerSignal.aborted) {
      controller.abort();
    } else {
      callerSignal.addEventListener('abort', handleCallerAbort, { once: true });
    }
  }

  return {
    signal: controller.signal,
    timedOut: () => timedOut,
    cleanup: () => {
      window.clearTimeout(timeoutId);
      callerSignal?.removeEventListener('abort', handleCallerAbort);
    },
  };
}

function isErrorBody(value: unknown): value is ApiErrorBody {
  if (typeof value !== 'object' || value === null) {
    return false;
  }
  const error = (value as { error?: unknown }).error;
  if (typeof error !== 'object' || error === null) {
    return false;
  }
  const { code, message } = error as { code?: unknown; message?: unknown };
  return typeof code === 'string' && typeof message === 'string';
}

function mapRequestFailure(
  error: unknown,
  callerSignal: AbortSignal | undefined,
  timedOut: boolean,
): ApiError {
  if (error instanceof ApiError) {
    return error;
  }
  if (timedOut) {
    return new ApiError(
      'timeout',
      '请求超时。后端分析可能耗时较长，请稍后重试或缩小输入。',
    );
  }
  if (callerSignal?.aborted) {
    return new ApiError('aborted', '请求已取消。');
  }
  if (error instanceof DOMException && error.name === 'AbortError') {
    return new ApiError('aborted', '请求已取消。');
  }
  return new ApiError('network', BACKEND_UNREACHABLE_MESSAGE);
}

async function requestJson<T>(path: string, options: RequestOptions): Promise<T> {
  const linked = createLinkedController(options.signal, options.timeoutMs ?? DEFAULT_TIMEOUT_MS);

  try {
    let response: Response;
    try {
      response = await fetch(apiUrl(path), {
        method: options.method,
        headers: { Accept: 'application/json', ...options.headers },
        body: options.body,
        signal: linked.signal,
      });
    } catch (error) {
      throw mapRequestFailure(error, options.signal, linked.timedOut());
    }

    let text: string;
    try {
      text = await response.text();
    } catch (error) {
      throw mapRequestFailure(error, options.signal, linked.timedOut());
    }

    let payload: unknown;
    if (text) {
      try {
        payload = JSON.parse(text) as unknown;
      } catch {
        payload = undefined;
      }
    }

    if (!response.ok) {
      const body = isErrorBody(payload) ? payload.error : undefined;
      // Vite 等开发代理连接不上后端时会返回不带错误信封的 5xx。
      // 若沿用“后端返回错误”会让用户误以为扫描逻辑出错，这里按不可达处理。
      if (!body && response.status >= 500) {
        throw new ApiError('network', BACKEND_UNREACHABLE_MESSAGE, {
          status: response.status,
        });
      }
      const details = body && Array.isArray(body.details) ? body.details : [];
      throw new ApiError(
        'http',
        body?.message ?? `后端返回错误（HTTP ${response.status}）。`,
        { status: response.status, code: body?.code, details },
      );
    }

    if (payload === undefined) {
      if (options.allowEmpty) {
        return undefined as T;
      }
      throw new ApiError('invalid_response', '后端返回了无法解析的响应。', {
        status: response.status,
      });
    }

    return payload as T;
  } finally {
    linked.cleanup();
  }
}

/**
 * 下载类请求：成功时返回二进制内容，失败时与 `requestJson` 使用同一套错误结构。
 *
 * 报告导出不能直接用 `window.open`：那样 404/503 会把错误 JSON 展示给用户。
 */
async function requestFile(path: string, options: RequestOptions): Promise<Blob> {
  const linked = createLinkedController(options.signal, options.timeoutMs ?? DEFAULT_TIMEOUT_MS);

  try {
    let response: Response;
    try {
      response = await fetch(apiUrl(path), {
        method: options.method,
        headers: { Accept: 'application/octet-stream' },
        signal: linked.signal,
      });
    } catch (error) {
      throw mapRequestFailure(error, options.signal, linked.timedOut());
    }

    if (!response.ok) {
      let payload: unknown;
      try {
        const text = await response.text();
        payload = text ? (JSON.parse(text) as unknown) : undefined;
      } catch {
        payload = undefined;
      }

      const body = isErrorBody(payload) ? payload.error : undefined;
      if (!body && response.status >= 500) {
        throw new ApiError('network', BACKEND_UNREACHABLE_MESSAGE, {
          status: response.status,
        });
      }
      const details = body && Array.isArray(body.details) ? body.details : [];
      throw new ApiError(
        'http',
        body?.message ?? `后端返回错误（HTTP ${response.status}）。`,
        { status: response.status, code: body?.code, details },
      );
    }

    try {
      return await response.blob();
    } catch (error) {
      throw mapRequestFailure(error, options.signal, linked.timedOut());
    }
  } finally {
    linked.cleanup();
  }
}

/** 从本地扫描历史导出报告；报告不包含完整源代码。 */
export async function downloadReport(
  scanId: string,
  format: ReportFormat,
  options: { signal?: AbortSignal } = {},
): Promise<Blob> {
  const query = new URLSearchParams({ format });
  return requestFile(
    `/api/v1/history/${encodeURIComponent(scanId)}/report?${query.toString()}`,
    {
      method: 'GET',
      signal: options.signal,
      timeoutMs: 30_000,
    },
  );
}

/** 探测后端是否可达；失败不代表扫描功能一定不可用，仅用于顶部状态展示。 */
export async function checkHealth(options: { signal?: AbortSignal } = {}): Promise<HealthResponse> {
  return requestJson<HealthResponse>('/api/v1/health', {
    method: 'GET',
    signal: options.signal,
    timeoutMs: 10_000,
  });
}

export async function scanCode(
  request: ScanRequest,
  options: { signal?: AbortSignal } = {},
): Promise<ScanResponse> {
  return requestJson<ScanResponse>('/api/v1/scan', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(request),
    signal: options.signal,
  });
}

interface UploadScanOptions {
  language?: string;
  signal?: AbortSignal;
}

export async function scanUpload(
  file: File,
  options: UploadScanOptions,
): Promise<ScanResponse> {
  const formData = new FormData();
  formData.append('file', file, file.name);
  if (options.language) {
    formData.append('language', options.language);
  }

  // 不要手动设置 Content-Type：浏览器需要自行生成 multipart boundary。
  return requestJson<ScanResponse>('/api/v1/scan/upload', {
    method: 'POST',
    body: formData,
    signal: options.signal,
  });
}

/**
 * 为一条候选发现生成修复建议。
 *
 * 超时单独放宽：后端可能按 LLM_TIMEOUT_SECONDS 重试多次，
 * 不应让前端的 90 秒扫描超时提前中断修复请求。
 */
export async function generateRepair(
  request: RepairRequest,
  options: { signal?: AbortSignal } = {},
): Promise<RepairSuggestion> {
  return requestJson<RepairSuggestion>('/api/v1/repair', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(request),
    signal: options.signal,
    timeoutMs: 150_000,
  });
}

/**
 * 生成请求包的解析摘要与脱敏预览，不调用 LLM。
 *
 * 预览不会调用 LLM；返回的 `preview_fingerprint` 必须原样带回正式审计请求，
 * 后端据此确认“用户看到的内容”与“实际发送的内容”一致。
 */
export async function previewRequestAudit(
  rawRequest: string,
  options: { signal?: AbortSignal } = {},
): Promise<RequestAuditResponse> {
  return requestJson<RequestAuditResponse>('/api/v1/audit/request', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ raw_request: rawRequest, preview_only: true }),
    signal: options.signal,
    timeoutMs: 30_000,
  });
}

/** 发起请求包审计；启用 LLM 时必须携带确认标记与预览指纹。 */
export async function auditHttpRequest(
  request: RequestAuditRequest,
  options: { signal?: AbortSignal } = {},
): Promise<RequestAuditResponse> {
  return requestJson<RequestAuditResponse>('/api/v1/audit/request', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(request),
    signal: options.signal,
    timeoutMs: 150_000,
  });
}

interface HistoryListOptions {
  page: number;
  pageSize: number;
  signal?: AbortSignal;
}

/** 分页读取扫描历史（只含元数据）。 */
export async function listHistory(
  options: HistoryListOptions,
): Promise<HistoryListResponse> {
  const query = new URLSearchParams({
    page: String(options.page),
    page_size: String(options.pageSize),
  });
  return requestJson<HistoryListResponse>(`/api/v1/history?${query.toString()}`, {
    method: 'GET',
    signal: options.signal,
    timeoutMs: 15_000,
  });
}

/** 读取一条扫描历史详情（含候选发现与分析器状态）。 */
export async function getHistory(
  scanId: string,
  options: { signal?: AbortSignal } = {},
): Promise<HistoryDetail> {
  return requestJson<HistoryDetail>(`/api/v1/history/${encodeURIComponent(scanId)}`, {
    method: 'GET',
    signal: options.signal,
    timeoutMs: 15_000,
  });
}

/** 删除一条扫描历史；成功时后端返回 204，无响应体。 */
export async function deleteHistory(
  scanId: string,
  options: { signal?: AbortSignal } = {},
): Promise<void> {
  await requestJson<undefined>(`/api/v1/history/${encodeURIComponent(scanId)}`, {
    method: 'DELETE',
    signal: options.signal,
    timeoutMs: 15_000,
    allowEmpty: true,
  });
}


/** 下载请求包审计报告。 */
export async function downloadRequestReport(
  auditId: string,
  format: ReportFormat,
  options: { signal?: AbortSignal } = {},
): Promise<Blob> {
  const query = new URLSearchParams({ format });
  return requestFile(
    `/api/v1/audit/request/history/${encodeURIComponent(auditId)}/report?${query.toString()}`,
    {
      method: 'GET',
      signal: options.signal,
      timeoutMs: 30_000,
    },
  );
}

/** 分页读取请求审计历史（只含元数据）。 */
export async function listRequestHistory(
  options: { page: number; pageSize: number; signal?: AbortSignal },
): Promise<RequestHistoryListResponse> {
  const query = new URLSearchParams({
    page: String(options.page),
    page_size: String(options.pageSize),
  });
  return requestJson<RequestHistoryListResponse>(
    `/api/v1/audit/request/history?${query.toString()}`,
    { method: 'GET', signal: options.signal, timeoutMs: 15_000 },
  );
}

/** 读取一条请求审计历史详情。 */
export async function getRequestHistory(
  auditId: string,
  options: { signal?: AbortSignal } = {},
): Promise<RequestHistoryDetail> {
  return requestJson<RequestHistoryDetail>(
    `/api/v1/audit/request/history/${encodeURIComponent(auditId)}`,
    { method: 'GET', signal: options.signal, timeoutMs: 15_000 },
  );
}

/** 删除一条请求审计历史。 */
export async function deleteRequestHistory(
  auditId: string,
  options: { signal?: AbortSignal } = {},
): Promise<void> {
  await requestJson<undefined>(
    `/api/v1/audit/request/history/${encodeURIComponent(auditId)}`,
    { method: 'DELETE', signal: options.signal, timeoutMs: 15_000, allowEmpty: true },
  );
}
