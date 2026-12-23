import { emptyWorkspace } from './catalog';

const accounts = [
  { id: 'sub-prod-001', name: 'Azure production', provider: 'Azure' },
  { id: 'sub-stage-002', name: 'Azure staging', provider: 'Azure' },
  { id: 'aws-data-003', name: 'AWS analytics', provider: 'AWS' },
];

const assessments = [
  ['Azure Storage Public Exposure Sweep', 'Running', 0, 'Storage', 68],
  ['Production IAM review', 'Paused', 0, 'Identity', 42],
  ['Network perimeter baseline', 'Completed', 1, 'Network', 100],
  ['Analytics encryption audit', 'Completed', 2, 'Database', 100],
  ['Key vault recovery review', 'Completed', 0, 'KeyVault', 100],
  ['Compute patch coverage', 'Completed', 1, 'Compute', 100],
];

const checks = [
  [1, 'CRITICAL', 'stglogsprod', 'Anonymous blob access enabled', 'Disable anonymous reads on the app-logs container and review its access policy.'],
  [2, 'HIGH', 'pipeline-deploy', 'Subscription-wide owner assignment', 'Limit the deployment identity to its resource group and remove unused permissions.'],
  [3, 'HIGH', 'nsg-stage-west', 'Management port exposed to public networks', 'Restrict management traffic to the approved administration network.'],
  [1, 'MEDIUM', 'stgbackupprod', 'Public network access enabled', 'Use a private endpoint for the backup account.'],
  [4, 'HIGH', 'events-db', 'Storage encryption disabled', 'Enable encryption on the database and check the recovery snapshot.'],
  [5, 'MEDIUM', 'kv-platform', 'Purge protection disabled', 'Enable purge protection and verify the retention period.'],
  [6, 'LOW', 'vm-web-02', 'Boot diagnostics unavailable', 'Configure managed boot diagnostics.'],
  [1, 'MEDIUM', 'stglogsprod', 'Blob versioning disabled', 'Enable versioning for the audit container.'],
  [2, 'HIGH', 'ops-automation', 'Dormant privileged assignment', 'Review ownership and expire unused role assignments.'],
  [3, 'MEDIUM', 'nsg-stage-west', 'Flow log retention below policy', 'Retain flow logs for the required audit period.'],
  [4, 'LOW', 'metrics-db', 'Backup retention below policy', 'Increase backup retention to the approved baseline.'],
  [6, 'LOW', 'vm-api-01', 'Missing resource owner tag', 'Set the service owner tag on the virtual machine.'],
];

export function createPreview() {
  const now = Date.now();
  const ago = minutes => new Date(now - minutes * 60000).toISOString();
  const tasks = assessments.map(([name, status, index, category, progress], i) => ({
    id: String(i + 1), name, account: accounts[index].id, category, progress, status,
    started: ago([84, 195, 640, 1650, 3450, 5100][i]),
    description: 'Review ' + category.toLowerCase() + ' controls in ' + accounts[index].name + '.',
    goals: ['Identify resources in scope', 'Review policy results', 'Prepare remediation report']
      .map((text, step) => ({ text, done: progress >= (step + 1) * 100 / 3 })),
  }));
  const findings = checks.map(([task, severity, resourceName, ruleName, remediation], i) => {
    const { category, account, started } = tasks[task - 1];
    return {
      id: String(8841 + i), scanId: String(task), account, severity, resourceName, ruleName, remediation,
      category, resourceId: account + '/' + resourceName,
      resourceGroup: ['rg-data', 'rg-platform', 'rg-network', 'analytics', 'rg-platform', 'rg-web'][task - 1],
      ruleId: 'OS-' + category.toUpperCase().slice(0, 4) + '-' + String(i + 1).padStart(3, '0'),
      detectedAt: new Date(Date.parse(started) + (23 + i * 2) * 60000).toISOString(),
      status: i === 0 ? 'Submitted' : i === 6 ? 'Accepted' : 'Pending',
      description: resourceName + ' failed the ' + category.toLowerCase() + ' baseline during ' + tasks[task - 1].name + '.',
      verification: i === 6 ? 'Verified' : 'Unverified', report: i === 0 ? 'Ready' : 'Draft',
    };
  });
  const assets = [];
  for (const finding of findings) {
    if (assets.some(a => a.id === finding.resourceId)) continue;
    assets.push({
      id: finding.resourceId, name: finding.resourceName, account: finding.account,
      category: finding.category, resourceGroup: finding.resourceGroup, risk: finding.severity,
      location: finding.account.startsWith('aws') ? 'eu-west-2' : 'UK South',
    });
  }
  const profiles = [
    { id: 'azure', name: 'Azure OpenAI', provider: 'Azure OpenAI', model: 'gpt-4.1', active: true, limit: 60 },
    { id: 'local', name: 'Local Ollama', provider: 'Ollama', model: 'qwen3', active: false, limit: 20 },
  ];
  const usage = Array.from({ length: 365 }, (_, day) => {
    const task = tasks[day % tasks.length];
    const input = Math.round(5300 + 2700 * Math.sin(day * 1.7) + (day * 1289) % 4700);
    return {
      id: String(day), account: task.account, task: task.id, profile: day % 4 ? 'azure' : 'local',
      time: ago(day * 1440), input, cache: Math.round(input * (0.09 + (day % 5) / 22)),
      output: Math.round(input * (0.15 + day % 3 / 12)),
    };
  });
  const calls = Array.from({ length: 31 }, (_, i) => {
    const task = tasks[i % tasks.length];
    return {
      id: String(i + 1), task: task.id, account: task.account, time: ago(3 + i * 2),
      tool: ['get_findings', 'get_compliance_posture', 'get_score', 'suggest_remediation', 'list_scans'][i % 5],
      agent: ['Planner', 'Main', 'Planner', 'Remediator', 'Planner'][i % 5],
      status: i % 9 === 3 ? 'Failed' : 'Success', duration: 80 + (i * 379) % 840,
      input: task.category,
    };
  });
  const traffic = calls.map(call => ({
    ...call, method: 'GET', path: ['/api/score', '/api/findings', '/api/scans', '/api/resources'][Number(call.id) % 4],
    code: call.status === 'Success' ? 200 : 503,
  }));
  const activity = calls.map(call => ({
    ...call, type: 'Tool', message: call.agent + ' · ' + call.tool, level: call.status === 'Failed' ? 'Error' : 'Info',
  }));
  activity.push(...findings.map(f => ({
    id: f.id, type: 'Finding', task: f.scanId, account: f.account, message: f.ruleName, time: f.detectedAt, level: 'Warn',
  })));
  const approvals = findings.filter(f => f.status !== 'Pending').map(f => ({
    id: f.id, finding: f.id, account: f.account, task: f.scanId, time: f.detectedAt, title: f.ruleName,
    details: f.remediation, status: f.status === 'Submitted' ? 'Pending' : 'Approved', source: 'Rule',
    actor: f.status === 'Submitted' ? 'Unassigned' : 'Reviewer',
  }));
  return {
    ...emptyWorkspace(), tasks, accounts, assets, findings, profiles, usage, calls, approvals, traffic,
    skills: [
      { id: 'baseline', name: 'Azure baseline', description: 'Check the subscription against its cloud security baseline.', bindings: ['planner'] },
      { id: 'review', name: 'Remediation review', description: 'Review the proposal and record any residual risk.', bindings: ['remediator'] },
      { id: 'report', name: 'Audit summary', description: 'Group the current findings by severity and owner.', bindings: ['reporter'] },
    ],
    servers: [{ id: 'docs', name: 'Cloud documentation', transport: 'HTTP', bindings: ['main'], enabled: false }],
    policies: [
      { id: 'changes', name: 'Review cloud changes', priority: 100, target: 'Remediation', match: 'All resources', policy: 'Require approval', enabled: true },
      { id: 'read', name: 'Read inventory', priority: 10, target: 'Inventory', match: 'All resources', policy: 'Allow', enabled: true },
    ],
    exclusions: [{ id: 'archive', name: 'Retired resources', target: 'Resource group', match: 'rg-archive', policy: 'Block', enabled: true }],
    files: [{ id: 'policy', name: 'review-policy.md', text: '# Review policy\n\nAll production changes require human approval.', folder: '', time: ago(200) }],
    activity: activity.sort((a, b) => Date.parse(b.time) - Date.parse(a.time)),
  };
}
