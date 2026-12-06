import { ClearOutlined, EyeOutlined } from '@ant-design/icons';
import { Button, Card, Input, Space, Typography } from 'antd';

const { TextArea } = Input;

const PLACEHOLDER = `POST /login?next=/home HTTP/1.1
Host: example.com
Authorization: Bearer <token>
Cookie: session=<session-id>
Content-Type: application/json

{"username":"alice","password":"..."}`;

interface RequestAuditPanelProps {
  rawRequest: string;
  onRawRequestChange: (value: string) => void;
  canPreview: boolean;
  /** 已生成过预览时，主操作让给“确认发送并审计”。 */
  previewReady: boolean;
  /** 当前正在执行的操作；只有预览阶段才在预览按钮上转圈。 */
  loading: 'preview' | 'audit' | null;
  onPreview: () => void;
  onClear: () => void;
}

/**
 * 请求包输入区。
 *
 * 这里不做任何解析：预览、脱敏与发送确认全部由后续步骤完成，前端只负责提交原文。
 */
export default function RequestAuditPanel({
  rawRequest,
  onRawRequestChange,
  canPreview,
  previewReady,
  loading,
  onPreview,
  onClear,
}: RequestAuditPanelProps) {
  const busy = loading !== null;

  return (
    <Card className="panel-card" title="输入 HTTP 请求报文">
      <Space direction="vertical" size="middle" className="input-panel">
        <TextArea
          className="code-textarea request-audit__textarea"
          value={rawRequest}
          onChange={(event) => onRawRequestChange(event.target.value)}
          placeholder={PLACEHOLDER}
          autoSize={{ minRows: 14, maxRows: 30 }}
          spellCheck={false}
          disabled={busy}
          aria-label="原始 HTTP 请求报文"
        />
        <div className="input-panel__meta">
          <Typography.Text type="secondary">
            {rawRequest.length.toLocaleString('zh-CN')} 字符
          </Typography.Text>
        </div>

        <Space wrap>
          <Button
            type={previewReady ? 'default' : 'primary'}
            size="large"
            icon={<EyeOutlined />}
            onClick={onPreview}
            disabled={!canPreview || busy}
            loading={loading === 'preview'}
          >
            预览脱敏结果
          </Button>
          <Button size="large" icon={<ClearOutlined />} onClick={onClear} disabled={busy}>
            清空
          </Button>
        </Space>
      </Space>
    </Card>
  );
}
