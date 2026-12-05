import AppHeader from './components/AppHeader';
import ScanPage from './pages/ScanPage';

/** 应用外壳：品牌栏 + 主工作区。 */
export default function App() {
  return (
    <div className="app-shell">
      <AppHeader />
      <main className="app-main">
        <ScanPage />
      </main>
    </div>
  );
}
