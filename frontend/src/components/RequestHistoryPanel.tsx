import {
  ArrowLeftOutlined,
  DeleteOutlined,
  EyeOutlined,
  ReloadOutlined,
} from '@ant-design/icons';
import {
  Alert,
  App as AntdApp,
  Button,
  Descriptions,
  Empty,
  Popconfirm,
  Space,
  Table,
  Tag,
  Typography,
} from 'antd';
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
import AnalyzerStatusList from './AnalyzerStatusList';
import ReportExportButtons from './ReportExportButtons';
import RequestFindingsView from './RequestFindingsView';
import SeverityStats from './SeverityStats';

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
 * 只展示历史中保存的元数据与发现；历史不包含原始报文或完整脱敏报文，
 * 因此不能从这里重新审计，也不能生成候选补丁。
 */
export default function RequestHistoryPanel() {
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
          <Typography.Text type="secondary" style={{ fontSize: 12 }}>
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
      width: 100,
      render: (value: number) => `${value} 条`,
    },
    {
      title: '操作',
      key: 'actions',
      width: 150,
      render: (_value, item) => (
        <Space size={0}>
          <Button
            size="small"
            type="link"
            icon={<EyeOutlined />}
            onClick={() => {
              void handleView(item);
            }}
          >
            详情
          </Button>
          <Popconfirm
            title="删除这条请求审计历史？"
            description="删除后无法通过界面恢复。"
            okText="删除"
            cancelText="取消"
            okButtonProps={{ danger: true }}
            onConfirm={() => handleDelete(item)}
          >
            <Button size="small" type="link" danger icon={<DeleteOutlined />}>
              删除
            </Button>
          </Popconfirm>
        </Space>
      ),
    },
  ];

  if (detail) {
    const statusMeta = scanStatusMeta(detail.status);
    const descriptions: DescriptionsProps['items'] = [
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
      <Space direction="vertical" size="middle" className="history-detail">
        <Space wrap>
          <ReportExportButtons scanId={detail.audit_id} kind="request" />
          <Button
            size="small"
            icon={<ArrowLeftOutlined />}
            onClick={() => {
              setDetail(null);
              setDetailError(null);
            }}
          >
            返回列表
          </Button>
        </Space>
        <Descriptions items={descriptions} size="small" bordered column={{ xs: 1, sm: 2 }} />
        <SeverityStats counts={detail.severity_counts} />
        {detail.analyzer_status.length > 0 ? (
          <AnalyzerStatusList statuses={detail.analyzer_status} />
        ) : null}
        <RequestFindingsView findings={detail.findings} repairContext={null} />
      </Space>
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
    <Space direction="vertical" size="small" style={{ width: '100%' }}>
      <Button
        size="small"
        icon={<ReloadOutlined />}
        onClick={() => void loadPage(page)}
        disabled={loading}
      >
        刷新
      </Button>
      <Table<RequestHistoryItem>
        rowKey="audit_id"
        size="small"
        loading={loading}
        columns={columns}
        dataSource={items}
        scroll={{ x: 760 }}
        pagination={{
          current: page,
          pageSize: PAGE_SIZE,
          total,
          showSizeChanger: false,
          showTotal: (count) => `共 ${count} 条`,
          onChange: (nextPage) => {
            void loadPage(nextPage);
          },
        }}
        locale={{
          emptyText: (
            <Empty
              image={Empty.PRESENTED_IMAGE_SIMPLE}
              description="还没有请求审计历史。完成一次正式审计后，这里会出现记录。"
            />
          ),
        }}
      />
    </Space>
  );
}