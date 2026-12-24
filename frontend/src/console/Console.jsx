import { Link, Navigate, Route, Routes } from 'react-router';
import { WorkspaceContext, useConsoleData } from './workspace';
import Shell, { Access } from './Shell';
import Dashboard from './Dashboard';
import { Settings } from './Settings';
import { Policies, AssetPolicies } from './Policies';
import { Notifications, ChatBot } from './Notifications';
import { MCP, Skills, Tools } from './Registry';
import { Agents, AgentDetail } from './Agents';
import { Models } from './Models';
import { Chat } from './Chat';
import { Executions, Traffic, Browser, Recordings, Logs, ApprovalRecords } from './History';
import { Assets, AssetSync, Workspace, CLI } from './Inventory';
import { Findings, FindingDetail } from './Findings';
import { Tasks, TaskDetail } from './Tasks';
import Posture from './Posture';
import { postureLinks } from './catalog';
import './console.css';
import './dashboard.css';
import './pages.css';

export default function Console({ preview }) {
  const workspace = useConsoleData(preview);
  return <WorkspaceContext.Provider value={workspace}>
    <Shell>
      <Routes>
        <Route index element={<Navigate to="/dashboard" replace />} />
        <Route path="/dashboard" element={<Dashboard />} />
        <Route path="/system/settings" element={<Settings />} />
        <Route path="/system/intercept" element={<Policies />} />
        <Route path="/system/intercept/assets" element={<AssetPolicies />} />
        <Route path="/system/notify" element={<Notifications />} />
        <Route path="/system/chat-bridge" element={<ChatBot />} />
        <Route path="/system/mcp" element={<MCP />} />
        <Route path="/system/skills" element={<Skills />} />
        <Route path="/system/tools" element={<Tools />} />
        <Route path="/system/agents" element={<Agents />} />
        <Route path="/system/agents/detail" element={<AgentDetail />} />
        <Route path="/system/llm" element={<Models />} />
        <Route path="/chat" element={<Chat />} />
        <Route path="/function/commands" element={<Executions />} />
        <Route path="/function/traffic" element={<Traffic />} />
        <Route path="/function/browser" element={<Browser />} />
        <Route path="/function/llm-records" element={<Recordings />} />
        <Route path="/system/logs" element={<Logs />} />
        <Route path="/system/intercept/approvals" element={<ApprovalRecords />} />
        <Route path="/function/assets" element={<Assets />} />
        <Route path="/function/sync" element={<AssetSync />} />
        <Route path="/function/workspace" element={<Workspace />} />
        <Route path="/cli" element={<CLI />} />
        <Route path="/function/findings" element={<Findings />} />
        <Route path="/function/findings/detail" element={<FindingDetail />} />
        <Route path="/function/tasks" element={<Tasks />} />
        <Route path="/function/tasks/detail" element={<TaskDetail />} />
        {!preview && postureLinks.map(([path]) => <Route key={path} path={path} element={<Posture name={path.slice(1)} />} />)}
        <Route path="/login" element={<Access />} />
        <Route path="/setup" element={<Access setup />} />
        <Route path="*" element={<Link className="os-link" to="/dashboard">Page unavailable. Return to dashboard</Link>} />
      </Routes>
    </Shell>
  </WorkspaceContext.Provider>;
}
