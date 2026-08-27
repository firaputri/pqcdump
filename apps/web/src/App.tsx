import { BrowserRouter, Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "@/components/AppShell";
import { SessionProvider } from "@/lib/session";
import { LiveCapturePage } from "@/pages/LiveCapture";
import { ServicesPage } from "@/pages/Services";
import { SessionsPage } from "@/pages/Sessions";
import { SessionCaptureDetailPage } from "@/pages/SessionCaptureDetail";
import { SessionInspectorPage } from "@/pages/SessionInspector";
import { EncryptAnalyzerPage } from "@/pages/EncryptAnalyzer";
import { PcapAnalyzerPage } from "@/pages/PcapAnalyzer";

export default function App() {
  return (
    <BrowserRouter>
      <SessionProvider>
        <Routes>
          <Route element={<AppShell />}>
            <Route index element={<LiveCapturePage />} />
            <Route path="services" element={<ServicesPage />} />
            <Route path="sessions" element={<SessionsPage />} />
            <Route path="sessions/detail/:sessionId" element={<SessionCaptureDetailPage />} />
            <Route path="sessions/:flowId" element={<SessionInspectorPage />} />
            <Route path="encrypt-analyzer" element={<EncryptAnalyzerPage />} />
            <Route path="pcap-analyzer" element={<PcapAnalyzerPage />} />
            <Route path="*" element={<Navigate to="/" replace />} />
          </Route>
        </Routes>
      </SessionProvider>
    </BrowserRouter>
  );
}
