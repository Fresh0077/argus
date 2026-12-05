/**
 * 与后端 `app/schemas/request_history.py` 对齐的类型。
 *
 * 历史只保存元数据、发现与分析器状态；不保存原始报文或完整脱敏报文。
 */

import type { RequestAnalyzerStatus } from './requestAudit';
import type {
  Finding,
  ModelInputCoverage,
  ScanStatus,
  SeverityCounts,
} from './scan';

export interface RequestHistoryItem {
  audit_id: string;
  created_at: string;
  method: string;
  path: string;
  scheme: string | null;
  http_version: string;
  status: ScanStatus;
  duration_ms: number;
  total_findings: number;
  severity_counts: SeverityCounts;
  source_counts: Record<string, number>;
  redaction_count: number;
  redaction_categories: string[];
  edited: boolean;
  llm_invoked: boolean;
  llm_input: ModelInputCoverage | null;
}

export interface RequestHistoryDetail extends RequestHistoryItem {
  findings: Finding[];
  analyzer_status: RequestAnalyzerStatus[];
}

export interface RequestHistoryListResponse {
  enabled: boolean;
  items: RequestHistoryItem[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
}