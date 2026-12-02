import { Alert } from 'antd';
import type { AnalyzerStatus } from '../types/scan';
import type { RequestedAnalyzers } from '../types/ui';

export default function NoFindingsNotice({
  statuses,
  requested,
}: {
  statuses: AnalyzerStatus[];
  requested: RequestedAnalyzers;
}) {
  const llm = statuses.find((status) => status.name === 'llm');
  if (llm?.state === 'success') {
    return <Alert showIcon type="info" message="模型在本次输入范围内未报告候选问题"
      description="请结合模型输入范围和人工复核判断代码风险。" />;
  }
  return (
    <Alert
      showIcon
      type={requested.llm ? 'warning' : 'info'}
      message="本次没有可用的 LLM 审计结果"
      description={llm?.reason ?? '请在概览中查看分析器状态。'}
    />
  );
}
