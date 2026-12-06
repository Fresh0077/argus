import AppHeader from './components/AppHeader';
import ScanPage from './pages/ScanPage';

/** 应用外壳：品牌栏 + 主工作区。 */
export default function App() {
  return (
    <div className="app-shell">
      <a className="skip-link" href="#main-content">
        跳到主要内容
      </a>
      <AppHeader />
      <main id="main-content" className="app-main" tabIndex={-1}>
        <ScanPage />
      </main>
    </div>
  );
}
