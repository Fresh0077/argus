import { ReloadOutlined } from '@ant-design/icons';
import {
  Alert,
  App as AntdApp,
  Button,
  Card,
  Drawer,
  Space,
  Tabs,
  Tag,
  Typography,
} from 'antd';
import type { DescriptionsProps, TableProps } from 'antd';
import { useCallback, useEffect, useRef, useState } from 'react';
import { languageLabel, scanStatusMeta } from '../constants/labels';
import {
  ApiError,
  deleteHistory,
  getHistory,
  listHistory,
} from '../services/apiClient';
import type { HistoryDetail, HistoryItem } from '../types/history';
import { formatDateTime, formatDuration } from '../utils/format';
import HistoryDetailShell from './HistoryDetailShell';
import HistoryFindingCount from './HistoryFindingCount';
import HistoryRowActions from './HistoryRowActions';
import HistoryTableShell from './HistoryTableShell';
import RequestHistoryPanel from './RequestHistoryPanel';

const PAGE_SIZE = 10;

type HistoryTab = 'scan' | 'request';

function historyErrorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    // 后端返回的 message 已是面向用户的安全文案；
    // 网络不可达等错误也由 ApiError 统一转换。
    return error.message;
  }
  return '读取扫描历史失败，请稍后重试。';
}

/**
 * 扫描历史：从顶部入口打开的抽屉。
 *
 * 列表只显示元数据；点击“详情”才请求完整结果。
 * 所有内容都来自后端，不在前端拼接或推测任何扫描结论。
 */
export default function HistoryDrawer({ open, onClose }: { open: boolean; onClose: () => void }) {
  const { message } = AntdApp.useApp();

  const [items, setItems] = useState<HistoryItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [enabled, setEnabled] = useState(true);
  // 列表标签页由外层控制：详情页返回时必须回到进入前的模块。
  const [activeTab, setActiveTab] = useState<HistoryTab>('scan');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [detail, setDetail] = useState<HistoryDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [requestDetailOpen, setRequestDetailOpen] = useState(false);
  const [refreshToken, setRefreshToken] = useState(0);

  const listRequestRef = useRef<AbortController | null>(null);
  const detailRequestRef = useRef<AbortController | null>(null);
  const lastRefreshRef = useRef(refreshToken);

  const loadPage = useCallback(async (targetPage: number) => {
    listRequestRef.current?.abort();
    const controller = new AbortController();
    listRequestRef.current = controller;

    setLoading(true);
    setError(null);
    try {
      const response = await listHistory({
        page: targetPage,
        pageSize: PAGE_SIZE,
        signal: controller.signal,
      });
      if (listRequestRef.current !== controller) {
        return;
      }
      setEnabled(response.enabled);
      setItems(response.items);
      setTotal(response.total);
      setPage(response.page);
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.kind === 'aborted') {
        return;
      }
      if (listRequestRef.current === controller) {
        setError(historyErrorMessage(requestError));
      }
    } finally {
      if (listRequestRef.current === controller) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!open) return;
    setDetail(null);
    setDetailError(null);
    setDetailLoading(false);
    void loadPage(1);
    return () => {
      listRequestRef.current?.abort();
      detailRequestRef.current?.abort();
      listRequestRef.current = null;
      detailRequestRef.current = null;
    };
  }, [open, loadPage]);

  useEffect(() => {
    if (lastRefreshRef.current === refreshToken) {
      return;
    }
    lastRefreshRef.current = refreshToken;
    if (open && !detail && activeTab === 'scan') {
      void loadPage(page);
    }
  }, [refreshToken, open, detail, activeTab, page, loadPage]);

  const handleView = async (item: HistoryItem) => {
    setActiveTab('scan');
    detailRequestRef.current?.abort();
    const controller = new AbortController();
    detailRequestRef.current = controller;

    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    try {
      const response = await getHistory(item.scan_id, { signal: controller.signal });
      if (detailRequestRef.current === controller) {
        setDetail(response);
      }
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.kind === 'aborted') {
        return;
      }
      if (detailRequestRef.current === controller) {
        setDetailError(historyErrorMessage(requestError));
      }
    } finally {
      if (detailRequestRef.current === controller) {
        setDetailLoading(false);
      }
    }
  };

  const handleDelete = async (item: HistoryItem) => {
    const listRequest = listRequestRef.current;
    try {
      await deleteHistory(item.scan_id);
      if (listRequest !== listRequestRef.current) return;
      message.success('已删除该条扫描历史。');
      if (detail?.scan_id === item.scan_id) {
        setDetail(null);
      }
      // 删掉当前页最后一条时回到上一页，避免停在空白页。
      const nextPage = items.length === 1 && page > 1 ? page - 1 : page;
      await loadPage(nextPage);
    } catch (requestError) {
      message.error(historyErrorMessage(requestError));
    }
  };

  const columns: TableProps<HistoryItem>['columns'] = [
    {
      title: '扫描时间',
      dataIndex: 'created_at',
      width: 176,
      render: (value: string) => formatDateTime(value),
    },
    {
      title: '文件 / 语言',
      key: 'source',
      render: (_value, item) => (
        <Space direction="vertical" size={0}>
          <Typography.Text ellipsis style={{ maxWidth: 220 }}>
            {item.filename ?? '未提供文件名'}
          </Typography.Text>
          <Typography.Text type="secondary" className="history-table__language">
            {languageLabel(item.language)}
          </Typography.Text>
        </Space>
      ),
    },
    {
      title: '状态',
      dataIndex: 'status',
      width: 100,
      render: (value: string) => {
        const meta = scanStatusMeta(value);
        return <Tag color={meta.color}>{meta.label}</Tag>;
      },
    },
    {
      title: '候选发现',
      dataIndex: 'total_findings',
      width: 200,
      render: (_value, item) => (
        <HistoryFindingCount total={item.total_findings} counts={item.severity_counts} />
      ),
    },
    {
      title: '操作',
      key: 'actions',
      width: 150,
      render: (_value, item) => (
        <HistoryRowActions
          onView={() => {
            void handleView(item);
          }}
          onDelete={() => handleDelete(item)}
          deleteTitle="删除这条扫描历史？"
          deleteDescription="删除后无法通过界面恢复。"
        />
      ),
    },
  ];

  const renderCard = (item: HistoryItem) => {
    const statusMeta = scanStatusMeta(item.status);
    return (
      <Card size="small" className="history-card">
        <div className="history-card__head">
          <Typography.Text strong ellipsis className="history-card__filename">
            {item.filename ?? '未提供文件名'}
          </Typography.Text>
          <Tag color={statusMeta.color}>{statusMeta.label}</Tag>
        </div>
        <Typography.Text type="secondary" className="history-card__meta">
          {formatDateTime(item.created_at)} · {languageLabel(item.language)}
        </Typography.Text>
        <div className="history-card__findings">
          <HistoryFindingCount total={item.total_findings} counts={item.severity_counts} />
        </div>
        <div className="history-card__actions">
          <HistoryRowActions
            onView={() => {
              void handleView(item);
            }}
            onDelete={() => handleDelete(item)}
            deleteTitle="删除这条扫描历史？"
            deleteDescription="删除后无法通过界面恢复。"
          />
        </div>
      </Card>
    );
  };

  const renderDetail = (record: HistoryDetail) => {
    const statusMeta = scanStatusMeta(record.status);
    const metadata: DescriptionsProps['items'] = [
      {
        key: 'created_at',
        label: '扫描时间',
        children: formatDateTime(record.created_at),
      },
      {
        key: 'scan_id',
        label: '扫描编号',
        children: (
          <Typography.Text code copyable={{ text: record.scan_id }}>
            {record.scan_id}
          </Typography.Text>
        ),
      },
      {
        key: 'filename',
        label: '文件名',
        children: record.filename ?? '未提供',
      },
      {
        key: 'language',
        label: '识别语言',
        children: languageLabel(record.language),
      },
      {
        key: 'status',
        label: '扫描状态',
        children: <Tag color={statusMeta.color}>{statusMeta.label}</Tag>,
      },
      {
        key: 'duration',
        label: '总耗时',
        children: formatDuration(record.duration_ms),
      },
      {
        key: 'findings',
        label: '候选发现',
        children: `${record.total_findings} 条`,
      },
      {
        key: 'encoding',
        label: '源文件解码',
        children: record.source_encoding ?? '未发生解码转换（JSON 提交）',
      },
    ];

    return (
      <HistoryDetailShell
        recordId={record.scan_id}
        exportKind="scan"
        metadata={metadata}
        severityCounts={record.severity_counts}
        analyzerStatuses={record.analyzer_status}
        findings={record.findings}
        emptyFindingsText="该次扫描没有记录到候选发现"
        note="该结果是扫描当时的快照。"
        onBack={() => {
          setDetail(null);
          setDetailError(null);
        }}
      />
    );
  };

  const body = detail ? (
    renderDetail(detail)
  ) : detailLoading ? (
    <div className="history-loading" role="status" aria-live="polite">
      <Typography.Text type="secondary">正在读取历史详情…</Typography.Text>
    </div>
  ) : detailError ? (
    <Alert
      type="error"
      showIcon
      message="无法读取历史详情"
      description={detailError}
      action={
        <Button size="small" onClick={() => setDetailError(null)}>
          返回列表
        </Button>
      }
    />
  ) : (
    <Tabs
      key="history-list"
      className={
        requestDetailOpen && activeTab === 'request'
          ? 'history-tabs history-tabs--detail'
          : 'history-tabs'
      }
      activeKey={activeTab}
      onChange={(key) => setActiveTab(key as HistoryTab)}
      items={[
        {
          key: 'scan',
          label: '源码扫描',
          children: (
            <>
              {!enabled ? (
                <Alert
                  type="warning"
                  showIcon
                  message="扫描历史功能未启用"
                  description="服务端配置 HISTORY_ENABLED=false，历史功能当前不可用。"
                />
              ) : null}
              {error ? (
                <Alert
                  type="error"
                  showIcon
                  message="无法读取扫描历史"
                  description={error}
                  action={
                    <Button size="small" onClick={() => void loadPage(page)}>
                      重试
                    </Button>
                  }
                />
              ) : enabled ? (
                <HistoryTableShell<HistoryItem>
                  items={items}
                  loading={loading}
                  getKey={(item) => item.scan_id}
                  columns={columns}
                  page={page}
                  pageSize={PAGE_SIZE}
                  total={total}
                  onPageChange={(nextPage) => {
                    void loadPage(nextPage);
                  }}
                  renderCard={renderCard}
                  emptyText="还没有扫描历史。完成一次扫描后，这里会出现记录。"
                />
              ) : null}
            </>
          ),
        },
        {
          key: 'request',
          label: '请求审计',
          children: (
            <RequestHistoryPanel
              key={open ? 'request-open' : 'request-closed'}
              refreshToken={refreshToken}
              active={activeTab === 'request'}
              onDetailChange={setRequestDetailOpen}
            />
          ),
        },
      ]}
    />
  );

  return (
    <Drawer
      title="历史记录"
      open={open}
      width="min(1080px, 96vw)"
      onClose={onClose}
      extra={
        !detail && !requestDetailOpen ? (
          <Button
            size="small"
            icon={<ReloadOutlined />}
            onClick={() => setRefreshToken((token) => token + 1)}
          >
            刷新
          </Button>
        ) : null
      }
    >
      {body}
    </Drawer>
  );
}