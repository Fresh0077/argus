import { ArrowLeftOutlined } from '@ant-design/icons';
import { Button, Descriptions, Empty, Space, Tabs, Typography } from 'antd';
import type { DescriptionsProps } from 'antd';
import type { Finding, SeverityCounts } from '../types/scan';
import AnalyzerStatusList from './AnalyzerStatusList';
import type { AnalyzerStatusLike } from './AnalyzerStatusList';
import FindingExplorer from './FindingExplorer';
import ReportExportButtons from './ReportExportButtons';
import SeverityStats from './SeverityStats';

interface HistoryDetailShellProps {
  /** 历史记录编号：源码扫描为 scan_id，请求审计为 audit_id。 */
  recordId: string;
  exportKind: 'scan' | 'request';
  metadata: DescriptionsProps['items'];
  severityCounts: SeverityCounts;
  analyzerStatuses: AnalyzerStatusLike[];
  findings: Finding[];
  /** 历史记录没有源代码，禁止生成候选补丁。 */
  typeLabel?: string;
  emptyFindingsText: string;
  note?: string;
  onBack: () => void;
}

/**
 * 源码扫描与请求审计共用的历史详情外壳。
 *
 * 只负责统一的返回、导出、概要与发现分区；两个模块各自提供元数据与数据。
 */
export default function HistoryDetailShell({
  recordId,
  exportKind,
  metadata,
  severityCounts,
  analyzerStatuses,
  findings,
  typeLabel,
  emptyFindingsText,
  note,
  onBack,
}: HistoryDetailShellProps) {
  const hasFindings = findings.length > 0;

  return (
    <div className="history-detail">
      <div className="history-detail__actions">
        <ReportExportButtons scanId={recordId} kind={exportKind} />
        <Button size="small" icon={<ArrowLeftOutlined />} onClick={onBack}>
          返回列表
        </Button>
      </div>

      <Tabs
        key="history-detail-tabs"
        className="history-detail__tabs"
        defaultActiveKey={hasFindings ? 'findings' : 'overview'}
        items={[
          {
            key: 'overview',
            label: '概要',
            children: (
              <Space direction="vertical" size="middle" className="history-detail__overview">
                <Descriptions
                  items={metadata}
                  size="small"
                  bordered
                  column={{ xs: 1, sm: 2 }}
                />
                <AnalyzerStatusList statuses={analyzerStatuses} />
                <SeverityStats counts={severityCounts} />
                {note ? (
                  <Typography.Paragraph type="secondary" className="history-detail__note">
                    {note}
                  </Typography.Paragraph>
                ) : null}
              </Space>
            ),
          },
          {
            key: 'findings',
            label: `发现 ${findings.length}`,
            children: hasFindings ? (
              <FindingExplorer
                findings={findings}
                repairContext={null}
                allowRepair={false}
                typeLabel={typeLabel}
              />
            ) : (
              <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={emptyFindingsText} />
            ),
          },
        ]}
      />
    </div>
  );
}