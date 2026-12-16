import { lazy, Suspense } from "react";
import { Link, Route, Routes } from "react-router-dom";
import AppShell from "./AppShell";
import ScanLayout from "./ScanLayout";
import { EmptyState, LoadingState } from "../components/States";
import DashboardPage from "../pages/DashboardPage";
import NewScanPage from "../pages/NewScanPage";
import ScanProgressPage from "../pages/ScanProgressPage";
import ResultsOverviewPage from "../pages/ResultsOverviewPage";
import BehavioralPage from "../pages/BehavioralPage";
import MaintainerPage from "../pages/MaintainerPage";
import TyposquatPage from "../pages/TyposquatPage";
import RiskAssessmentPage from "../pages/RiskAssessmentPage";
import ReportsPage from "../pages/ReportsPage";
import LoginPage from "../pages/LoginPage";
import AdminUsersPage from "../pages/AdminUsersPage";
import { authConfigured } from "../auth/supabaseClient";
import { useAuth } from "../auth/AuthContext";
import { Navigate, useLocation } from "react-router-dom";

// The graph (react-force-graph-2d) and the legacy v1 results are the
// heaviest screens: loaded on demand to keep the first load small.
const GraphPage = lazy(() => import("../pages/GraphPage"));
const LegacyResultsPage = lazy(() => import("../pages/LegacyResultsPage"));

function Lazy({ children, label }) {
    return <Suspense fallback={<LoadingState label={label} />}>{children}</Suspense>;
}

function NotFoundPage() {
    return (
        <EmptyState title="Page not found" action={<Link className="sg-button" to="/">Go to the dashboard</Link>}>
            This address does not match any SupplyGuard screen.
        </EmptyState>
    );
}

/*
 * Hash routes (HashRouter in App.jsx):
 *
 *   #/                              dashboard
 *   #/scan/new                      new scan (upload / investigate)
 *   #/scans/:scanId/progress        live job progress
 *   #/scans/:scanId                 results overview
 *   #/scans/:scanId/behavioral      behavioral code analysis
 *   #/scans/:scanId/maintainers     maintainer trust
 *   #/scans/:scanId/typosquat       AI typosquat detection
 *   #/scans/:scanId/graph           dependency graph
 *   #/scans/:scanId/risk            unified risk assessment
 *   #/reports                       scan history and report downloads
 *   #/legacy                        the v1 results view (and v1 scan)
 */
export default function AppRoutes() {
    return authConfigured ? <AuthenticatedRoutes /> : <DashboardRoutes />;
}

function DashboardRoutes() {
    return (
        <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route element={<AppShell />}>
                <Route index element={<DashboardPage />} />
                <Route path="scan/new" element={<NewScanPage />} />
                <Route path="scans/:scanId/progress" element={<ScanProgressPage />} />
                <Route path="scans/:scanId" element={<ScanLayout />}>
                    <Route index element={<ResultsOverviewPage />} />
                    <Route path="behavioral" element={<BehavioralPage />} />
                    <Route path="maintainers" element={<MaintainerPage />} />
                    <Route path="typosquat" element={<TyposquatPage />} />
                    <Route path="graph" element={<Lazy label="Loading the dependency graph…"><GraphPage /></Lazy>} />
                    <Route path="risk" element={<RiskAssessmentPage />} />
                </Route>
                <Route path="reports" element={<ReportsPage />} />
                <Route path="legacy" element={<Lazy label="Loading the legacy view…"><LegacyResultsPage /></Lazy>} />
                <Route path="*" element={<NotFoundPage />} />
            </Route>
        </Routes>
    );
}

function ProtectedRoute({ children, adminOnly = false }) {
    const auth = useAuth();
    const location = useLocation();

    if (auth.loading) return <LoadingState label="Checking account access…" />;
    if (!auth.user) return <Navigate to="/login" replace state={{ from: location }} />;
    if (adminOnly && !auth.isAdmin) return <Navigate to="/" replace />;
    if (!auth.hasAccess) return <Navigate to="/login" replace />;
    return children;
}

function AuthenticatedRoutes() {
    return (
        <Routes>
            <Route path="/login" element={<LoginPage />} />
            <Route element={<ProtectedRoute><AppShell /></ProtectedRoute>}>
                <Route index element={<DashboardPage />} />
                <Route path="scan/new" element={<NewScanPage />} />
                <Route path="scans/:scanId/progress" element={<ScanProgressPage />} />
                <Route path="scans/:scanId" element={<ScanLayout />}>
                    <Route index element={<ResultsOverviewPage />} />
                    <Route path="behavioral" element={<BehavioralPage />} />
                    <Route path="maintainers" element={<MaintainerPage />} />
                    <Route path="typosquat" element={<TyposquatPage />} />
                    <Route path="graph" element={<Lazy label="Loading the dependency graph…"><GraphPage /></Lazy>} />
                    <Route path="risk" element={<RiskAssessmentPage />} />
                </Route>
                <Route path="reports" element={<ReportsPage />} />
                <Route path="legacy" element={<Lazy label="Loading the legacy view…"><LegacyResultsPage /></Lazy>} />
                <Route path="admin/users" element={<ProtectedRoute adminOnly><AdminUsersPage /></ProtectedRoute>} />
                <Route path="*" element={<NotFoundPage />} />
            </Route>
        </Routes>
    );
}
