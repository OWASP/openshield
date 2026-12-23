import {
  LuActivity, LuBan, LuBellRing, LuBot, LuBrain, LuBug, LuClipboardList, LuFolderOpen,
  LuFolderSync, LuGlobe, LuLayoutDashboard, LuMessageSquare, LuNetwork, LuPlug,
  LuRadio, LuScrollText, LuSend, LuSettings2, LuShieldAlert, LuSparkles, LuTarget,
  LuTerminal, LuWrench, LuSquareTerminal, LuShieldCheck, LuScan, LuListOrdered,
  LuGitCompare, LuCpu, LuSearch,
} from 'react-icons/lu';

export const navigation = {
  Functions: [
    ['/dashboard', 'Dashboard', LuLayoutDashboard],
    ['/chat', 'Chat', LuMessageSquare],
    ['/function/tasks', 'Tasks', LuTarget],
    ['/function/findings', 'Findings', LuBug],
    ['/function/traffic', 'Traffic', LuActivity],
    ['/function/browser', 'Browser', LuGlobe],
    ['/function/commands', 'Tool Execution', LuTerminal],
    ['/function/llm-records', 'LLM Recording', LuRadio],
    ['/function/assets', 'Assets', LuNetwork],
    ['/function/sync', 'Asset Sync', LuFolderSync],
    ['/function/workspace', 'Workspace', LuFolderOpen],
    ['/cli', 'CLI', LuSquareTerminal],
  ],
  System: [
    ['/system/llm', 'LLM', LuBrain],
    ['/system/agents', 'Agent', LuBot],
    ['/system/mcp', 'MCP', LuPlug],
    ['/system/skills', 'Skill', LuSparkles],
    ['/system/tools', 'Tools', LuWrench],
    ['/system/notify', 'Notifications', LuBellRing],
    ['/system/chat-bridge', 'Chat bot', LuSend],
    ['/system/intercept', 'Interception Rules', LuShieldAlert],
    ['/system/intercept/assets', 'Asset Interception', LuBan],
    ['/system/intercept/approvals', 'Approval Records', LuClipboardList],
    ['/system/logs', 'Logs', LuScrollText],
    ['/system/settings', 'System Settings', LuSettings2],
  ],
};

export const postureLinks = [
  ['/monitoring', 'Monitoring', LuActivity],
  ['/discovery', 'Discovery', LuSearch],
  ['/prioritization', 'Prioritization', LuListOrdered],
  ['/scan', 'Detailed Scan', LuScan],
  ['/compliance', 'Compliance', LuShieldCheck],
  ['/drift', 'Drift', LuGitCompare],
  ['/ai', 'AI Layer', LuCpu],
];

export const agents = [
  ['goals', 'Goal Decomposer', 'Break an assessment into individually verifiable goals.'],
  ['planner', 'Planner', 'Identify coverage gaps and prioritise cloud posture checks.'],
  ['remediator', 'Remediator', 'Prepare a change proposal using the finding and its remediation playbook.'],
  ['verifier', 'Verifier', 'Compare the evidence after a change with the original finding.'],
  ['reporter', 'Report writer', 'Summarise scan results, business impact and remediation evidence.'],
  ['main', 'Main', 'Answer questions about findings and cloud resources in the active scope.'],
].map(([id, name, description]) => ({
  id, name, description, prompt: description, kind: id === 'reporter' ? 'Custom' : 'Built-in',
  profile: 'default', turns: 10, timeout: 30, trigger: id === 'main' ? 'On message' : 'Manual',
}));

export const tools = [
  ['scan', 'Request an OpenShield cloud posture assessment.', ['planner', 'verifier']],
  ['get_findings', 'Read findings for a completed scan.', ['main', 'planner', 'remediator', 'reporter', 'verifier']],
  ['get_compliance_posture', 'Review compliance controls by framework.', ['goals', 'planner', 'reporter', 'main']],
  ['get_attack_paths', 'Review existing cloud exposure relationships.', ['goals', 'planner']],
  ['explain_finding', 'Explain a finding using its recorded evidence.', ['main', 'reporter', 'remediator']],
  ['suggest_remediation', 'Prepare a remediation proposal for review.', ['remediator', 'main']],
  ['get_cves', 'Read vulnerability references from a finding.', ['main']],
  ['list_scans', 'List historical posture scans.', ['main', 'planner']],
  ['get_drift', 'Compare completed scan snapshots.', ['main', 'planner']],
  ['get_score', 'Read the latest assessed posture score.', ['main', 'planner']],
  ['search_knowledge', 'Find relevant cloud policy guidance.', ['planner', 'main']],
  ['read_file', 'Read an approved local project file.', ['remediator']],
  ['glob', 'List matching local project paths.', []],
  ['grep', 'Search local project text.', []],
  ['edit_file', 'Prepare a local file change for review.', []],
  ['write_file', 'Prepare a new local file for review.', []],
  ['run_command', 'Review a local CLI action before execution.', []],
].map(([name, description, bindings], i) => ({
  id: name, name, description, bindings, enabled: i < 11, kind: i < 11 ? 'System' : 'Local CLI',
}));

export const defaultSettings = {
  capture: true, recording: false, interval: 60, pageSize: 20, sendKey: 'Enter',
  concurrency: 3, timeout: 30, retries: 2, backoff: 5, strategy: 'Primary first',
  digest: 30, summaryLength: 120, assetLimit: 3, notifications: false,
};

export function emptyWorkspace() {
  return {
    tasks: [], findings: [], assets: [], approvals: [], calls: [], traffic: [], activity: [],
    accounts: [], usage: [], agents, tools, profiles: [], servers: [], skills: [], files: [],
    channels: [], deliveries: [], policies: [], exclusions: [], conversations: [], recordings: [],
    settings: defaultSettings,
  };
}

export const taskLink = id => '/function/tasks/detail?id=' + encodeURIComponent(id);
export const runLink = id => '/function/tasks/detail?run=' + encodeURIComponent(id);
export const findingLink = id => '/function/findings/detail?id=' + encodeURIComponent(id);
export const agentLink = id => '/system/agents/detail?id=' + encodeURIComponent(id);

export function formatDate(value, timeOnly = false) {
  if (!value || Number.isNaN(Date.parse(value))) return 'Unknown';
  const options = timeOnly ? { timeStyle: 'medium' } : { dateStyle: 'medium', timeStyle: 'short' };
  return new Date(value).toLocaleString('en-GB', options);
}

export function groupBy(items, key) {
  const groups = new Map();
  for (const item of items) {
    const value = item[key] || 'Unassigned';
    if (!groups.has(value)) groups.set(value, []);
    groups.get(value).push(item);
  }
  return [...groups];
}

export function matches(query, ...values) {
  const needle = query.trim().toLowerCase();
  return values.some(value => String(value ?? '').toLowerCase().includes(needle));
}

export function unique(items, key) {
  return [...new Set(items.map(item => item[key]).filter(Boolean))];
}

export function download(name, content, type = 'text/plain') {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([content], { type }));
  link.download = name;
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 1000);
}

export function exportRows(rows, name, format) {
  if (format === 'JSON') {
    download(name + '.json', JSON.stringify(rows, null, 2), 'application/json');
    return;
  }
  const fields = Object.keys(rows[0]);
  function csvCell(value) {
    let text = String(value ?? '');
    if (/^\s*[=+@-]/.test(text)) text = "'" + text;
    return '"' + text.replaceAll('"', '""') + '"';
  }
  const lines = rows.map(row => fields.map(field => csvCell(row[field])).join(','));
  download(name + '.csv', [fields.join(','), ...lines].join('\r\n'), 'text/csv');
}
