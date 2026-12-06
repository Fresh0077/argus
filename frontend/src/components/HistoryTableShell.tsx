import { Empty, Pagination, Spin, Table } from 'antd';
import type { PaginationProps, TableProps } from 'antd';
import { cloneElement, isValidElement } from 'react';
import type { ReactElement, ReactNode } from 'react';

/** 给分页的上/下一页补上可访问名称。 */
const renderPaginationItem: PaginationProps['itemRender'] = (_page, type, original) => {
  if (type !== 'prev' && type !== 'next') {
    return original;
  }
  const label = type === 'prev' ? '上一页' : '下一页';
  return isValidElement(original)
    ? cloneElement(original as ReactElement<{ 'aria-label'?: string; title?: string }>, {
        'aria-label': label,
        title: label,
      })
    : original;
};

interface HistoryTableShellProps<T> {
  items: T[];
  loading: boolean;
  getKey: (item: T) => string;
  columns: TableProps<T>['columns'];
  page: number;
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  renderCard: (item: T) => ReactNode;
  emptyText: string;
}

/**
 * 源码扫描与请求审计共用的历史列表外壳。
 *
 * 桌面端表格、移动端卡片、刷新与分页都在这里统一；两个模块只提供列定义与卡片内容。
 */
export default function HistoryTableShell<T>({
  items,
  loading,
  getKey,
  columns,
  page,
  pageSize,
  total,
  onPageChange,
  renderCard,
  emptyText,
}: HistoryTableShellProps<T>) {
  return (
    <div className="history-list">
      <Table<T>
        className="history-table"
        rowKey={getKey}
        size="small"
        loading={loading}
        columns={columns}
        dataSource={items}
        scroll={{ x: 760 }}
        pagination={{
          current: page,
          pageSize,
          total,
          showSizeChanger: false,
          showTotal: (count) => `共 ${count} 条`,
          onChange: onPageChange,
          itemRender: renderPaginationItem,
        }}
        locale={{
          emptyText: <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={emptyText} />,
        }}
      />

      <Spin spinning={loading}>
        <div className="history-cards">
          {items.length > 0 ? (
            items.map((item) => (
              <div key={getKey(item)} className="history-card-slot">
                {renderCard(item)}
              </div>
            ))
          ) : (
            <Empty image={Empty.PRESENTED_IMAGE_SIMPLE} description={emptyText} />
          )}
          {total > 0 ? (
            <Pagination
              size="small"
              current={page}
              pageSize={pageSize}
              total={total}
              showSizeChanger={false}
              onChange={onPageChange}
              itemRender={renderPaginationItem}
            />
          ) : null}
        </div>
      </Spin>
    </div>
  );
}