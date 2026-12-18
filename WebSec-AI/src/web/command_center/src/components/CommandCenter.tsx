import { AIModelBrain } from "./AIModelBrain";
import { AgentTimeline } from "./AgentTimeline";
import { AssessmentControls } from "./AssessmentControls";
import { AutonomousAgentPanel } from "./AutonomousAgentPanel";
import { EvidenceGraph } from "./EvidenceGraph";
import { FindingPanel } from "./FindingPanel";
import { FollowUpPanel } from "./FollowUpPanel";
import { LiveTerminal } from "./LiveTerminal";
import { ActivityLogPage } from "./ActivityLogPage";
import { OverviewKpis } from "./OverviewKpis";
import { ReportsPage } from "./ReportsPage";
import { SettingsPage } from "./SettingsPage";
import { ToolHub3D } from "./ToolHub3D";
import { TopNav } from "./TopNav";
import { TargetLab } from "./TargetLab";
import { WorkflowStatus } from "./WorkflowStatus";
import { useCommandCenter } from "../state/CommandCenterContext";

export function CommandCenter() {
  const { view } = useCommandCenter();

  return (
    <div className="app-shell">
      <TopNav />
      {view === "command" ? (
        <div className="cc-dashboard">
          <OverviewKpis />
          <div className="overview-grid">
            <div className="overview-col">
              <ToolHub3D />
              <FollowUpPanel />
            </div>
            <div className="overview-col">
              <AgentTimeline />
              <LiveTerminal />
            </div>
          </div>
        </div>
      ) : null}
      {view === "scan" ? (
        <div className="cc-dashboard">
          <AssessmentControls />
          <WorkflowStatus />
          <div className="three-zone">
            <AIModelBrain />
            <TargetLab />
            <ToolHub3D />
          </div>
          <div className="ops-row">
            <LiveTerminal />
            <AgentTimeline />
          </div>
        </div>
      ) : null}
      {view === "autonomous" ? <AutonomousAgentPanel /> : null}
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
      {view === "settings" ? (
        <div className="page-wrap">
          <SettingsPage />
        </div>
      ) : null}
    </div>
  );
}
