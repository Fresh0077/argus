import { DeleteOutlined, EyeOutlined } from '@ant-design/icons';
import { Button, Popconfirm, Space } from 'antd';

interface HistoryRowActionsProps {
  onView: () => void;
  onDelete: () => void | Promise<void>;
  deleteTitle: string;
  deleteDescription: string;
}

/** 历史列表与移动卡片共用的操作按钮。 */
export default function HistoryRowActions({
  onView,
  onDelete,
  deleteTitle,
  deleteDescription,
}: HistoryRowActionsProps) {
  return (
    <Space size={0}>
      <Button size="small" type="link" icon={<EyeOutlined />} onClick={onView}>
        详情
      </Button>
      <Popconfirm
        title={deleteTitle}
        description={deleteDescription}
        okText="删除"
        cancelText="取消"
        okButtonProps={{ danger: true }}
        onConfirm={() => {
          void onDelete();
        }}
      >
        <Button size="small" type="link" danger icon={<DeleteOutlined />}>
          删除
        </Button>
      </Popconfirm>
    </Space>
  );
}