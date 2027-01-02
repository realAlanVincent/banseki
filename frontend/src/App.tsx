import { Navigate, Route, Routes } from "react-router-dom";
import AppShell from "./components/AppShell";
import {
  ActivityClient,
  AgentClient,
  OverviewClient,
  SandboxClient,
} from "./components/RouteClients";

export default function App() {
  return (
    <AppShell>
      <Routes>
        <Route path="/" element={<OverviewClient />} />
        <Route path="/agent" element={<AgentClient />} />
        <Route path="/activity" element={<ActivityClient />} />
        <Route path="/sandbox" element={<SandboxClient />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </AppShell>
  );
}
