import { Alert, Space } from 'antd';
import { analyzerNameLabel, analyzerStateMeta } from '../constants/labels';
import type { AnalyzerState, AnalyzerStatus } from '../types/scan';

const ALERT_TYPE: Record<AnalyzerState, 'info' | 'warning' | 'error'> = {
  success: 'info',
  skipped: 'info',
  unavailable: 'warning',
  failed: 'error',
};

/**
 * 是否值得展开成提示。
 *
 * 所有非成功状态都展示原因：LLM 是否执行完全由服务端配置决定，
 * 用户看不到开关，因此“跳过”同样需要解释。
 */
function shouldShow(status: AnalyzerStatus): boolean {
  return status.state !== 'success';
}

/**
 * 把非成功状态的分析器展开成可读提示。
 *
 * 标签上的 tooltip 不足以承载“LLM 未配置”这类关键信息，
 * 因此这里逐条展示原因，避免用户误以为“没发现问题 = 安全”。
 */
export default function AnalyzerNotices({ statuses }: { statuses: AnalyzerStatus[] }) {
  const notices = statuses.filter(shouldShow);

  if (notices.length === 0) {
    return null;
  }

  return (
    <Space direction="vertical" size="small" className="analyzer-notices">
      {notices.map((status) => {
        const meta = analyzerStateMeta(status.state);
        return (
          <Alert
            key={status.name}
            type={ALERT_TYPE[status.state]}
            showIcon
            message={`${analyzerNameLabel(status.name)}：${meta.label}`}
            description={status.reason ?? '后端未提供原因。'}
          />
        );
      })}
    </Space>
  );
}
