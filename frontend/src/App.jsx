import { HashRouter } from "react-router-dom";
import "./App.css";
import AppRoutes from "./app/routes";

/*
 * Phase 8: the app is a hash router (no server rewrite needed for
 * vite preview or static hosting). The former single-component app was
 * split up:
 *   - the dashboard JSX moved to src/pages/DashboardPage.jsx (same
 *     sections and wording, now fed by the latest v2 scan when there is
 *     one, else the saved v1 scan);
 *   - the v1 scan flow (ScanPage -> ScanProgress -> ScanResults, with
 *     cancel / retry and the supplyguard_latest_scan restore) moved to
 *     src/pages/LegacyResultsPage.jsx at #/legacy;
 *   - new scans use /api/v2 (src/pages/NewScanPage.jsx).
 * Routes: src/app/routes.jsx. Shell: src/app/AppShell.jsx.
 */
function App() {
    return (
        <HashRouter>
            <AppRoutes />
        </HashRouter>
    );
}

export default App;
