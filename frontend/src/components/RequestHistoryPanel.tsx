import { Alert, App as AntdApp, Button, Card, Space, Tag, Typography } from 'antd';
import type { DescriptionsProps, TableProps } from 'antd';
import { useCallback, useEffect, useRef, useState } from 'react';
import { scanStatusMeta } from '../constants/labels';
import {
  ApiError,
  deleteRequestHistory,
  getRequestHistory,
  listRequestHistory,
} from '../services/apiClient';
import type {
  RequestHistoryDetail,
  RequestHistoryItem,
} from '../types/requestHistory';
import { formatDateTime, formatDuration, formatModelCoverage } from '../utils/format';
import HistoryDetailShell from './HistoryDetailShell';
import HistoryFindingCount from './HistoryFindingCount';
import HistoryRowActions from './HistoryRowActions';
import HistoryTableShell from './HistoryTableShell';

const PAGE_SIZE = 10;

function errorMessage(error: unknown): string {
  if (error instanceof ApiError) {
    return error.message;
  }
  return '读取请求审计历史失败，请稍后重试。';
}

/**
 * 请求审计历史：列表与详情。
 *
 * 与源码扫描共用历史列表和详情外壳；数据、列定义与元数据在这里适配。
 * 历史不包含原始报文或完整脱敏报文，因此不能从这里重新审计。
 */
interface RequestHistoryPanelProps {
  /** 抽屉顶部刷新按钮的计数；递增时重新加载当前页。 */
  refreshToken?: number;
  /** 当前模块是否激活；未激活时不响应顶部刷新。 */
  active?: boolean;
  /** 通知外层当前是否处于详情页，用于隐藏模块标签与刷新按钮。 */
  onDetailChange?: (open: boolean) => void;
}

export default function RequestHistoryPanel({
  refreshToken = 0,
  active = true,
  onDetailChange,
}: RequestHistoryPanelProps) {
  const { message } = AntdApp.useApp();

  const [items, setItems] = useState<RequestHistoryItem[]>([]);
  const [total, setTotal] = useState(0);
  const [page, setPage] = useState(1);
  const [enabled, setEnabled] = useState(true);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [detail, setDetail] = useState<RequestHistoryDetail | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);

  const listRef = useRef<AbortController | null>(null);
  const detailRef = useRef<AbortController | null>(null);
  const lastRefreshRef = useRef(refreshToken);

  useEffect(
    () => () => {
      listRef.current?.abort();
      detailRef.current?.abort();
    },
    [],
  );

  const loadPage = useCallback(async (targetPage: number) => {
    listRef.current?.abort();
    const controller = new AbortController();
    listRef.current = controller;

    setLoading(true);
    setError(null);
    try {
      const response = await listRequestHistory({
        page: targetPage,
        pageSize: PAGE_SIZE,
        signal: controller.signal,
      });
      if (listRef.current !== controller) {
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
      if (listRef.current === controller) {
        setError(errorMessage(requestError));
      }
    } finally {
      if (listRef.current === controller) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadPage(1);
    return () => {
      listRef.current?.abort();
      detailRef.current?.abort();
    };
  }, [loadPage]);

  useEffect(() => {
    onDetailChange?.(detail !== null);
  }, [detail, onDetailChange]);

  useEffect(() => () => onDetailChange?.(false), [onDetailChange]);

  useEffect(() => {
    if (lastRefreshRef.current === refreshToken) {
      return;
    }
    lastRefreshRef.current = refreshToken;
    if (active && !detail) {
      void loadPage(page);
    }
  }, [refreshToken, active, detail, page, loadPage]);

  const handleView = async (item: RequestHistoryItem) => {
    detailRef.current?.abort();
    const controller = new AbortController();
    detailRef.current = controller;

    setDetail(null);
    setDetailError(null);
    setDetailLoading(true);
    try {
      const response = await getRequestHistory(item.audit_id, {
        signal: controller.signal,
      });
      if (detailRef.current === controller) {
        setDetail(response);
      }
    } catch (requestError) {
      if (requestError instanceof ApiError && requestError.kind === 'aborted') {
        return;
      }
      if (detailRef.current === controller) {
        setDetailError(errorMessage(requestError));
      }
    } finally {
      if (detailRef.current === controller) {
        setDetailLoading(false);
      }
    }
  };

  const handleDelete = async (item: RequestHistoryItem) => {
    try {
      await deleteRequestHistory(item.audit_id);
      message.success('已删除该条请求审计历史。');
      const nextPage = items.length === 1 && page > 1 ? page - 1 : page;
      await loadPage(nextPage);
    } catch (requestError) {
      message.error(errorMessage(requestError));
    }
  };

  const columns: TableProps<RequestHistoryItem>['columns'] = [
    {
      title: '审计时间',
      dataIndex: 'created_at',
      width: 176,
      render: (value: string) => formatDateTime(value),
    },
    {
      title: '方法 / 路径',
      key: 'target',
      render: (_value, item) => (
        <Space direction="vertical" size={0}>
          <Typography.Text ellipsis style={{ maxWidth: 260 }}>
            {item.method} {item.path}
          </Typography.Text>
          <Typography.Text type="secondary" className="history-table__language">
            {item.scheme ? `${item.scheme} · ` : ''}
            {item.http_version}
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
          deleteTitle="删除这条请求审计历史？"
          deleteDescription="删除后无法通过界面恢复。"
        />
      ),
    },
  ];

  const renderCard = (item: RequestHistoryItem) => {
    const statusMeta = scanStatusMeta(item.status);
    return (
      <Card size="small" className="history-card">
        <div className="history-card__head">
          <Typography.Text strong ellipsis className="history-card__filename">
            {item.method} {item.path}
          </Typography.Text>
          <Tag color={statusMeta.color}>{statusMeta.label}</Tag>
        </div>
        <Typography.Text type="secondary" className="history-card__meta">
          {formatDateTime(item.created_at)}
          {item.scheme ? ` · ${item.scheme}` : ''} · {item.http_version}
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
            deleteTitle="删除这条请求审计历史？"
            deleteDescription="删除后无法通过界面恢复。"
          />
        </div>
      </Card>
    );
  };

  if (detail) {
    const statusMeta = scanStatusMeta(detail.status);
    const metadata: DescriptionsProps['items'] = [
      { key: 'created', label: '审计时间', children: formatDateTime(detail.created_at) },
      {
        key: 'id',
        label: '审计编号',
        children: (
          <Typography.Text code copyable={{ text: detail.audit_id }}>
            {detail.audit_id}
          </Typography.Text>
        ),
      },
      { key: 'method', label: '方法', children: detail.method },
      { key: 'path', label: '路径', children: detail.path },
      {
        key: 'scheme',
        label: '协议',
        children: detail.scheme ?? '未知（非 absolute-form）',
      },
      { key: 'http', label: 'HTTP 版本', children: detail.http_version },
      {
        key: 'status',
        label: '审计状态',
        children: <Tag color={statusMeta.color}>{statusMeta.label}</Tag>,
      },
      { key: 'duration', label: '总耗时', children: formatDuration(detail.duration_ms) },
      {
        key: 'redaction',
        label: '自动脱敏',
        children: `${detail.redaction_count} 处`,
      },
      {
        key: 'edited',
        label: '手动编辑确认稿',
        children: detail.edited ? '是' : '否',
      },
      {
        key: 'llm',
        label: '是否调用 LLM',
        children: detail.llm_invoked ? '是' : '否',
      },
      {
        key: 'coverage',
        label: '模型输入范围',
        children: detail.llm_input ? formatModelCoverage(detail.llm_input) : '未记录',
      },
    ];

    return (
      <HistoryDetailShell
        recordId={detail.audit_id}
        exportKind="request"
        metadata={metadata}
        severityCounts={detail.severity_counts}
        analyzerStatuses={detail.analyzer_status}
        findings={detail.findings}
        typeLabel="风险类型"
        emptyFindingsText="该次审计没有记录到候选发现"
        note="历史只保存元数据与发现，不包含原始报文或完整脱敏报文。"
        onBack={() => {
          setDetail(null);
          setDetailError(null);
        }}
      />
    );
  }

  if (detailLoading) {
    return (
      <div className="history-loading" role="status" aria-live="polite">
        <Typography.Text type="secondary">正在读取审计详情…</Typography.Text>
      </div>
    );
  }

  if (detailError) {
    return (
      <Alert
        type="error"
        showIcon
        message="无法读取审计详情"
        description={detailError}
        action={
          <Button size="small" onClick={() => setDetailError(null)}>
            返回列表
          </Button>
        }
      />
    );
  }

  if (!enabled) {
    return (
      <Alert
        type="warning"
        showIcon
        message="请求审计历史功能未启用"
        description="服务端配置 HISTORY_ENABLED=false，历史功能当前不可用。"
      />
    );
  }

  if (error) {
    return (
      <Alert
        type="error"
        showIcon
        message="无法读取请求审计历史"
        description={error}
        action={
          <Button size="small" onClick={() => void loadPage(page)}>
            重试
          </Button>
        }
      />
    );
  }

  return (
    <HistoryTableShell<RequestHistoryItem>
      items={items}
      loading={loading}
      getKey={(item) => item.audit_id}
      columns={columns}
      page={page}
      pageSize={PAGE_SIZE}
      total={total}
      onPageChange={(nextPage) => {
        void loadPage(nextPage);
      }}
      renderCard={renderCard}
      emptyText="还没有请求审计历史。完成一次正式审计后，这里会出现记录。"
    />
  );
}