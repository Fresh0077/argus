import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { App as AntdApp, ConfigProvider } from 'antd';
import zhCN from 'antd/locale/zh_CN';
import 'antd/dist/reset.css';
import './styles/global.css';
import App from './App';

// 颜色以 global.css 的变量为唯一来源，避免品牌色在两处漂移。
const rootStyles = getComputedStyle(document.documentElement);
const color = (name: string, fallback: string): string =>
  rootStyles.getPropertyValue(name).trim() || fallback;

const rootElement = document.getElementById('root');
if (!rootElement) {
  throw new Error('页面缺少 #root 挂载点');
}

createRoot(rootElement).render(
  <StrictMode>
    <ConfigProvider
      locale={zhCN}
      theme={{
        token: {
          colorPrimary: color('--argus-accent', '#1668dc'),
          colorInfo: color('--argus-accent', '#1668dc'),
          colorBgLayout: color('--argus-bg', '#f3f5f9'),
          colorBorderSecondary: color('--argus-border', '#e3e8ef'),
          colorText: color('--argus-ink', '#16202e'),
          colorTextSecondary: color('--argus-muted', '#5b6b7f'),
          colorTextTertiary: color('--argus-muted-light', '#667085'),
          colorTextQuaternary: color('--argus-muted-light', '#667085'),
          borderRadius: 8,
          fontSize: 14,
          fontFamily:
            'system-ui, -apple-system, "Segoe UI", "Microsoft YaHei", "PingFang SC", sans-serif',
        },
        components: {
          Card: {
            headerFontSize: 16,
            headerHeight: 56,
            headerPadding: 24,
            bodyPadding: 24,
          },
          Button: {
            fontWeight: 500,
            defaultShadow: 'none',
            primaryShadow: 'none',
            dangerShadow: 'none',
          },
          Tabs: {
            titleFontSize: 14,
            horizontalItemPadding: '10px 0',
          },
          Table: {
            headerBg: color('--argus-surface-muted', '#f8fafc'),
            headerColor: color('--argus-ink', '#16202e'),
            headerSplitColor: color('--argus-border', '#e3e8ef'),
          },
          Tag: {
            defaultBg: color('--argus-surface-subtle', '#f6f8fa'),
            defaultColor: color('--argus-ink', '#16202e'),
          },
        },
      }}
    >
      <AntdApp>
        <App />
      </AntdApp>
    </ConfigProvider>
  </StrictMode>,
);
