import { Space, Tag, Typography } from 'antd';
import { SEVERITY_ORDER, severityMeta } from '../constants/labels';
import type { SeverityCounts } from '../types/scan';

/** 历史列表中的发现数量：总数 + 各等级非零计数。 */
export default function HistoryFindingCount({
  total,
  counts,
}: {
  total: number;
  counts: SeverityCounts;
}) {
  if (total === 0) {
    return <Typography.Text type="secondary">0 条</Typography.Text>;
  }

  return (
    <Space size={[4, 4]} wrap>
      <Typography.Text>{total} 条</Typography.Text>
      {SEVERITY_ORDER.filter((severity) => counts[severity] > 0).map((severity) => {
        const meta = severityMeta(severity);
        return (
          <Tag key={severity} color={meta.color}>
            {meta.label} {counts[severity]}
          </Tag>
        );
      })}
    </Space>
  );
}