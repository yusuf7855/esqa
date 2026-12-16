import { lazy, Suspense, type ReactNode } from "react";
import { Navigate, Route, Routes, useLocation } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { api, ApiError } from "./lib/api";
import { ProjectLayout } from "./components/Layout";
import { ErrorBox, Loading } from "./components/ui";
import Projects from "./pages/Projects";
import Overview from "./pages/Overview";

const Quality = lazy(() => import("./pages/Quality"));
const Architecture = lazy(() => import("./pages/Architecture"));
const Memory = lazy(() => import("./pages/Memory"));
const Security = lazy(() => import("./pages/Security"));
const Standards = lazy(() => import("./pages/Standards"));
const StandardRules = lazy(() => import("./pages/StandardRules"));
const Findings = lazy(() => import("./pages/Findings"));
const Source = lazy(() => import("./pages/Source"));
const History = lazy(() => import("./pages/History"));
const Reports = lazy(() => import("./pages/Reports"));
const Settings = lazy(() => import("./pages/Settings"));
const TokenGate = lazy(() => import("./pages/TokenGate"));

/** Old /misra?rule=8.4 links -> /rules?std=MISRA-C:2012&rule=8.4 */
function MisraRedirect() {
  const loc = useLocation();
  const sp = new URLSearchParams(loc.search);
  sp.set("std", "MISRA-C:2012");
  return <Navigate to={`../rules?${sp.toString()}`} replace />;
}

function Page({ children }: { children: ReactNode }) {
  return <Suspense fallback={<Loading />}>{children}</Suspense>;
}

/** Root redirect: the only project directly, otherwise the project list. */
function Home() {
  const q = useQuery({ queryKey: ["projects"], queryFn: api.projects });
  const loc = useLocation();
  if (q.isLoading) return <Loading />;
  if (q.error instanceof ApiError && q.error.status === 401) return <Page><TokenGate /></Page>;
  if (q.error) return <ErrorBox error={q.error} />;
  if (q.data?.length === 1 && loc.pathname === "/") return <Navigate to={`/p/${q.data[0].id}/overview`} replace />;
  return <Navigate to="/projects" replace />;
}

export default function App() {
  return (
    <Routes>
      <Route path="/" element={<Home />} />
      <Route path="/projects" element={<Projects />} />
      <Route path="/login" element={<Page><TokenGate /></Page>} />
      <Route path="/p/:pid" element={<ProjectLayout />}>
        <Route index element={<Navigate to="overview" replace />} />
        <Route path="overview" element={<Overview />} />
        <Route path="quality" element={<Page><Quality /></Page>} />
        <Route path="architecture" element={<Page><Architecture /></Page>} />
        <Route path="memory" element={<Page><Memory /></Page>} />
        <Route path="security" element={<Page><Security /></Page>} />
        <Route path="standards" element={<Page><Standards /></Page>} />
        <Route path="rules" element={<Page><StandardRules /></Page>} />
        <Route path="misra" element={<MisraRedirect />} />
        <Route path="findings" element={<Page><Findings /></Page>} />
        <Route path="source" element={<Page><Source /></Page>} />
        <Route path="history" element={<Page><History /></Page>} />
        <Route path="reports" element={<Page><Reports /></Page>} />
        <Route path="settings" element={<Page><Settings /></Page>} />
      </Route>
      <Route path="*" element={<Navigate to="/" replace />} />
    </Routes>
  );
}
