import { AIModelBrain } from "./AIModelBrain";
import { AgentTimeline } from "./AgentTimeline";
import { AgentWorkingBanner } from "./AgentWorkingBanner";
import { AppSidebar } from "./AppSidebar";
import { ArtexPage } from "./ArtexPage";
import { AppTopbar } from "./AppTopbar";
import { AssessmentControls } from "./AssessmentControls";
import { AutonomousAgentPanel } from "./AutonomousAgentPanel";
import { ChatPage } from "./ChatPage";
import { DashboardEngagement } from "./DashboardEngagement";
import { EvidenceGraph } from "./EvidenceGraph";
import { FindingPanel } from "./FindingPanel";
import { FindingsPreview } from "./FindingsPreview";
import { FollowUpPanel } from "./FollowUpPanel";
import { LiveTerminal } from "./LiveTerminal";
import { ActivityLogPage } from "./ActivityLogPage";
import { OverviewKpis } from "./OverviewKpis";
import { ReportsPage } from "./ReportsPage";
import {
  AgentsPage,
  ApprovalsPage,
  AssetsPage,
  ChatBotPage,
  CoveragePage,
  EngagementShortcuts,
  ExecutionsPage,
  LlmPage,
  LlmRecordsPage,
  LogsPage,
  NotificationsPage,
  TasksPage,
  WorkspacePage,
} from "./EngagementPages";
import { HumanValidationPage } from "./HumanValidationPage";
import { ResearchPage } from "./ResearchPage";
import { ScanProgress } from "./ScanProgress";
import { SettingsPage } from "./SettingsPage";
import { StatusStrip } from "./StatusStrip";
import { ToolHub3D } from "./ToolHub3D";
import { TargetLab } from "./TargetLab";
import { WorkflowStatus } from "./WorkflowStatus";
import { useCommandCenter } from "../state/CommandCenterContext";

export function CommandCenter() {
  const { view, agentWorking } = useCommandCenter();

  return (
    <div className={`app-shell artex-shell ${agentWorking ? "agent-is-working" : ""}`}>
      <AppSidebar />
      <div className="artex-main">
        <AppTopbar />
        <AgentWorkingBanner />
        {view === "command" ? (
          <div className="cc-dashboard">
            <StatusStrip />
            <EngagementShortcuts />
            <OverviewKpis />
            <DashboardEngagement />
            <div className="overview-grid agent-first-grid">
              <div className="overview-col overview-agent">
                <AgentTimeline />
                <LiveTerminal />
              </div>
              <div className="overview-col">
                <FindingsPreview />
                <FollowUpPanel />
                <ToolHub3D />
              </div>
            </div>
          </div>
        ) : null}
        {view === "chat" ? <ChatPage /> : null}
        {view === "scan" ? (
          <div className="cc-dashboard">
            <StatusStrip />
            <AssessmentControls />
            <WorkflowStatus />
            <ScanProgress />
            <div className="three-zone">
              <AIModelBrain />
              <TargetLab />
              <ToolHub3D />
            </div>
            <div className="ops-row">
              <AgentTimeline />
              <LiveTerminal />
            </div>
          </div>
        ) : null}
        {view === "autonomous" ? <AutonomousAgentPanel /> : null}
        {view === "tasks" ? <TasksPage /> : null}
        {view === "assets" ? <AssetsPage /> : null}
        {view === "coverage" ? <CoveragePage /> : null}
        {view === "workspace" ? <WorkspacePage /> : null}
        {view === "executions" ? <ExecutionsPage /> : null}
        {view === "llm" ? <LlmPage /> : null}
        {view === "llm-records" ? <LlmRecordsPage /> : null}
        {view === "agents" ? <AgentsPage /> : null}
        {view === "chatbot" ? <ChatBotPage /> : null}
        {view === "artex" ? <ArtexPage /> : null}
        {view === "approvals" ? <ApprovalsPage /> : null}
        {view === "notifications" ? <NotificationsPage /> : null}
        {view === "logs" ? <LogsPage /> : null}
        {view === "findings" ? (
          <div className="page-wrap findings-page">
            <FindingPanel />
            <details className="panel evidence-fold">
              <summary className="panel-h">Evidence graph</summary>
              <div className="panel-b">
                <EvidenceGraph />
              </div>
            </details>
          </div>
        ) : null}
        {view === "evidence" ? (
          <div className="page-wrap">
            <EvidenceGraph />
          </div>
        ) : null}
        {view === "tools" ? (
          <div className="page-wrap">
            <ToolHub3D standalone />
          </div>
        ) : null}
        {view === "reports" ? (
          <div className="page-wrap">
            <ReportsPage />
          </div>
        ) : null}
        {view === "activity" ? (
          <div className="page-wrap">
            <ActivityLogPage />
          </div>
        ) : null}
        {view === "research" ? <ResearchPage /> : null}
        {view === "human-validation" ? <HumanValidationPage /> : null}
        {view === "settings" ? (
          <div className="page-wrap">
            <SettingsPage />
          </div>
        ) : null}
      </div>
    </div>
  );
}
