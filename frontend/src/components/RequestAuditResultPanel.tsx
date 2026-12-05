import { SendOutlined } from '@ant-design/icons';
import { Alert, Button, Card, Empty, Input, Space, Spin, Typography } from 'antd';
import type { RequestAuditResponse } from '../types/requestAudit';
import type { ScanErrorInfo } from '../types/ui';
import { formatModelCoverage } from '../utils/format';
import ReportExportButtons from './ReportExportButtons';
import RequestFindingsView from './RequestFindingsView';
import SeverityStats from './SeverityStats';

interface RequestAuditResultPanelProps {
  response: RequestAuditResponse | null;
  /** 预览文本，可手动编辑；编辑后需要重新确认。 */
  previewText: string;
  onPreviewTextChange: (value: string) => void;
  loading: 'preview' | 'audit' | null;
  error: ScanErrorInfo | null;
  onAudit: () => void;
  onRetry: () => void;
  onEditAgain: () => void;
}

/** 请求包审计的右侧工作区：脱敏预览、发送确认、审计结果。 */
export default function RequestAuditResultPanel({
  response,
  previewText,
  onPreviewTextChange,
  loading,
  error,
  onAudit,
  onRetry,
  onEditAgain,
}: RequestAuditResultPanelProps) {
  if (loading !== null) {
    return (
      <Card className="panel-card" aria-busy="true">
        <div className="results-loading" role="status" aria-live="polite">
          <Spin size="large" />
          <Typography.Text strong>
            {loading === 'preview' ? '正在生成脱敏预览…' : '正在审计…'}
          </Typography.Text>
        </div>
      </Card>
    );
  }

  if (error && !response) {
    return (
      <Card className="panel-card">
        <Alert
          type="error"
          showIcon
          message={error.title}
          description={
            <div>
              <p className="error-message">{error.message}</p>
              {error.details.length > 0 ? (
                <ul className="error-details">
                  {error.details.map((detail, index) => (
                    <li key={`${index}-${detail}`}>{detail}</li>
                  ))}
                </ul>
              ) : null}
            </div>
          }
          action={
            <Button size="small" onClick={onRetry}>
              重新预览
            </Button>
          }
        />
      </Card>
    );
  }

  if (!response) {
    return (
      <Card className="panel-card" title="脱敏预览">
        <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description="尚未预览" />
      </Card>
    );
  }

  return (
    <Space direction="vertical" size="middle" className="request-audit-result">
      {error ? <Alert type="error" showIcon message={error.title} description={error.message} /> : null}
      <Card className="panel-card" title={response.preview_only ? '初始预览摘要' : '确认稿摘要'}>
        <Space direction="vertical" size="small">
          <Typography.Text>{response.parsed.method} · {response.parsed.http_version} · {response.parsed.header_count} 个请求头 · {response.parsed.parameter_count} 个参数 · 正文 {response.parsed.body.kind}</Typography.Text>
          <Typography.Text>自动脱敏 {response.redaction.redacted_count} 处{response.redaction.categories.length ? `（${response.redaction.categories.join('、')}）` : ''}</Typography.Text>
          <Typography.Text>{(response.edited || (response.preview_only && previewText !== response.redacted_request)) ? '预览已手动编辑' : '使用自动脱敏预览'}</Typography.Text>
        </Space>
      </Card>
      <Card
        className="panel-card"
        title={response.preview_only ? '脱敏预览' : '本次确认的报文'}
        extra={
          response.preview_only ? (
            <Typography.Text type="secondary" className="request-audit__meta">
              {previewText.replace(/\r?\n$/, '').split(/\r?\n/).length} 行 · 可编辑
            </Typography.Text>
          ) : null
        }
      >
        {response.preview_only ? (
          <Input.TextArea
            className="request-audit__editor"
            value={previewText}
            onChange={(event) => onPreviewTextChange(event.target.value)}
            autoSize={{ minRows: 12, maxRows: 24 }}
            spellCheck={false}
            aria-label="脱敏预览，可编辑"
          />
        ) : (
          <pre className="request-preview" aria-label="本次确认的报文">
            {response.redacted_request}
          </pre>
        )}
      </Card>

      {response.preview_only ? (
        <Card className="panel-card" title="发送确认">
          <Space direction="vertical" size="middle" className="request-audit__confirm">
            <Typography.Text type="secondary">
              确认后，将按模型输入上限发送上方文本。
            </Typography.Text>
            <Button
              type="primary"
              size="large"
              block
              icon={<SendOutlined />}
              disabled={!previewText.trim()}
              onClick={onAudit}
            >
              确认发送并审计
            </Button>
          </Space>
        </Card>
      ) : (
        <>
          <AuditResultCard response={response} />
          <Button onClick={onEditAgain}>返回编辑预览</Button>
        </>
      )}
    </Space>
  );
}

function AuditResultCard({ response }: { response: RequestAuditResponse }) {
  const llmStatus = response.analyzer_status.find(
    (status) => status.name === 'http_request_llm',
  );

  return (
    <Card
      className="panel-card"
      title="审计结果"
      extra={
        response.history_status === 'saved' ? (
          <ReportExportButtons scanId={response.audit_id} kind="request" />
        ) : null
      }
    >
      {response.history_status === 'failed' || response.history_status === 'disabled' ? (
        <Alert
          type={response.history_status === 'failed' ? 'warning' : 'info'}
          message={
            response.history_status === 'failed'
              ? '本次审计未能保存，无法导出报告。'
              : '历史保存已关闭，本次结果仅在当前页面可用。'
          }
        />
      ) : null}
      {response.status !== 'completed' ? (
        <Alert
          type="warning"
          showIcon
          message="LLM 审计未完成"
          description={llmStatus?.reason ?? '未获得 LLM 审计结果。'}
        />
      ) : null}

      <Typography.Paragraph>
        {response.llm_invoked
          ? response.status === 'completed' ? '模型已完成审计。' : '已尝试调用模型，未取得有效结果。'
          : '本次没有调用模型。'}
        {response.llm_input ? ` 本次模型输入范围：${formatModelCoverage(response.llm_input)}。` : ''}
      </Typography.Paragraph>
      {response.status === 'completed' ? (
        <>
          <SeverityStats counts={response.summary.severity_counts} />
          <RequestFindingsView
            findings={response.findings}
            repairContext={{
              sourceCode: response.redacted_request,
              language: 'http',
              filename: 'request.http',
            }}
          />
        </>
      ) : null}    </Card>
  );
}
