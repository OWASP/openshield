import { useEffect, useState } from 'react';
import { Link, useLocation, useSearchParams } from 'react-router';
import {
  LuArrowLeft, LuBug, LuCircleAlert, LuCircleCheck, LuCircleHelp, LuClock,
  LuDownload, LuFileUp, LuShieldAlert, LuTriangleAlert,
} from 'react-icons/lu';
import { api } from '../utils/api';
import { SEVERITY_DEFINITIONS, severityRank } from '../utils/severity';
import { countBySeverity } from '../utils/monitoring';
import { exportRows, findingLink, formatDate, groupBy, matches, taskLink, unique } from './catalog';
import { errorText, liveFinding, useWorkspace } from './workspace';
import { Badge, Button, Card, Copy, Empty, Facts, Modal, PageTitle, Search, Select, Table, Tabs } from './ui';

const icons = [LuShieldAlert, LuTriangleAlert, LuCircleAlert, LuCircleHelp, LuCircleHelp];

export function FindingTable({ rows, grouped = false }) {
  const { data } = useWorkspace();
  const location = useLocation();
  const columns = [
    ['Severity', f => <Badge>{f.severity}</Badge>],
    ['Finding', f => <Link to={findingLink(f.id)} state={{ from: location.pathname + location.search }}
      className="os-truncate" title={f.ruleName}>{f.ruleName || f.ruleId}</Link>],
    ['Asset', f => <Link to={'/function/assets?q=' + encodeURIComponent(f.resourceName)}>{f.resourceName}</Link>],
    ['Status', f => <Badge>{f.status}</Badge>],
    ['Report', 'report'],
  ];
  if (!grouped) columns.push(['Task', f => f.scanId && <Link to={taskLink(f.scanId)} className="os-truncate">
    {data.tasks.find(task => task.id === f.scanId)?.name || f.scanId}</Link>]);
  columns.push(['Detected', f => formatDate(f.detectedAt)]);
  return <Table label="Findings" rows={rows} columns={columns} empty="No matching findings." />;
}

export function Findings() {
  const { data, preview, lastUpdate } = useWorkspace();
  const [params, setParams] = useSearchParams();
  const [exportOpen, setExportOpen] = useState(false);
  const [assetQuery, setAssetQuery] = useState('');
  const [selectedAsset, setSelectedAsset] = useState('');
  const view = params.get('view') || 'All findings';
  const query = params.get('q') || '';
  const severity = params.get('severity') || 'All';
  const sort = params.get('sort') || 'By severity';
  const counts = countBySeverity(data.findings);

  function set(key, value) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: true });
    setSelectedAsset('');
  }
  const filters = [
    ['status', 'All statuses', unique(data.findings, 'status')],
    ['report', 'All report stages', unique(data.findings, 'report')],
    ['verification', 'All verification states', unique(data.findings, 'verification')],
    ['category', 'All types', unique(data.findings, 'category')],
    ['scanId', 'All tasks', data.tasks.map(task => [task.id, task.name])],
  ];
  const filtered = data.findings.filter(f =>
    matches(query, f.ruleName, f.ruleId, f.resourceName, f.category, f.description) &&
    (severity === 'All' || f.severity === severity) &&
    filters.every(([key]) => !params.get(key) || params.get(key) === f[key])
  ).sort((a, b) => {
    if (sort === 'By asset') return (a.resourceName || '').localeCompare(b.resourceName || '');
    if (sort === 'Newest first') return Date.parse(b.detectedAt) - Date.parse(a.detectedAt);
    return severityRank(b.severity) - severityRank(a.severity);
  });
  const shown = view === 'By asset' && selectedAsset ? filtered.filter(f => f.resourceId === selectedAsset) : filtered;
  const statuses = preview ? [['Pending', LuClock], ['Submitted', LuFileUp], ['Accepted', LuCircleCheck]]
    : unique(data.findings, 'status').slice(0, 3).map(status => [status, LuClock]);
  const metrics = [
    ['Total findings', data.findings.length, LuBug, () => { setParams({}); setSelectedAsset(''); }],
    ...statuses.map(([status, Icon]) => [status, data.findings.filter(f => f.status === status).length, Icon, () => set('status', status)]),
    ...SEVERITY_DEFINITIONS.filter(level => level.id !== 'INFO' || counts.INFO)
      .map((level, i) => [level.label, counts[level.id], icons[i], () => set('severity', level.id)]),
  ];
  return <div className="os-page">
    <PageTitle title="Findings" description="Cloud configuration and compliance findings">
      <Tabs label="Group findings" value={view} options={['All findings', 'By task', 'By asset']} onChange={v => set('view', v)} />
    </PageTitle>
    <div className="os-finding-counts">{metrics.map(([name, value, Icon, choose]) =>
      <button key={name} className="os-card" disabled={!preview && !lastUpdate} onClick={choose}>
        <span className="os-muted">{name}</span>
        <strong className={'tone-' + name.toLowerCase()}><Icon />{preview || lastUpdate ? value : 'N/A'}</strong>
      </button>)}</div>
    <div className="os-row">
      <Search value={query} onChange={value => set('q', value)} placeholder="Search findings" />
      <Tabs label="Severity" options={['All', ...SEVERITY_DEFINITIONS.filter(level => level.id !== 'INFO' || counts.INFO)
        .map(level => [level.id, level.label])]} value={severity} onChange={v => set('severity', v)} />
      {filters.map(([key, label, options]) => <Select key={key} label={label} value={params.get(key) || ''} all={label}
        options={options} onChange={v => set(key, v)} />)}
      <Select label="Sort findings" options={['By severity', 'Newest first', 'By asset']} value={sort} onChange={v => set('sort', v)} />
      {params.size > 0 && <Button onClick={() => { setParams({}); setSelectedAsset(''); }}>Reset</Button>}
      <Button className="os-end" icon={LuDownload} onClick={() => setExportOpen(true)} disabled={!shown.length}>Export</Button>
    </div>
    {view === 'By asset' ? <div className="os-split">
      <Card className="os-stack">
        <Search placeholder="Filter assets" value={assetQuery} onChange={setAssetQuery} />
        <div className="os-choices">
          <button className={!selectedAsset ? 'chosen' : ''} onClick={() => setSelectedAsset('')}>All assets <Badge>{filtered.length}</Badge></button>
          {groupBy(filtered, 'resourceId').filter(([, rows]) => matches(assetQuery, rows[0].resourceName)).map(([id, rows]) =>
            <button key={id} className={selectedAsset === id ? 'chosen' : ''} onClick={() => setSelectedAsset(id)}>
              {rows[0].resourceName || id}<Badge>{rows.length}</Badge>
            </button>)}
          {!filtered.length && <Empty>No assets linked to the current selection.</Empty>}
        </div>
      </Card>
      <FindingTable rows={shown} />
    </div> : view === 'By task' && shown.length ? groupBy(shown, 'scanId').map(([id, rows]) =>
      <details key={id} open className="os-group">
        <summary>{data.tasks.find(t => t.id === id)?.name || id} · {rows.length}</summary>
        <FindingTable rows={rows} grouped />
      </details>) : <FindingTable rows={shown} />}
    {exportOpen && <Modal title="Export findings" close={() => setExportOpen(false)}>
      <p>{shown.length} findings match the current selection.</p>
      <div className="os-row">{['CSV', 'JSON'].map(format => <Button key={format} icon={LuDownload} onClick={() => {
        exportRows(shown.map(({ id, scanId, ruleId, ruleName, severity, category, resourceId, resourceName, status, verification, detectedAt, remediation }) =>
          ({ id, scanId, ruleId, ruleName, severity, category, resourceId, resourceName, status, verification, detectedAt, remediation })), 'findings', format);
        setExportOpen(false);
      }}>{format}</Button>)}</div>
    </Modal>}
  </div>;
}

export function ReviewButton({ finding }) {
  const { data, preview, update } = useWorkspace();
  const record = data.approvals.find(a => a.finding === finding.id);
  if (!preview) return null;
  if (record) return <Link to="/system/intercept/approvals" className="os-link">Review · {record.status}</Link>;
  function submit() {
    const request = {
      id: crypto.randomUUID(), task: finding.scanId, finding: finding.id, title: finding.ruleName,
      account: finding.account, details: finding.remediation, status: 'Pending',
      actor: 'Unassigned', source: 'Operator', time: new Date().toISOString(),
    };
    update(current => ({
      ...current, approvals: [request, ...current.approvals],
      findings: current.findings.map(f => f.id === finding.id ? { ...f, status: 'Submitted', report: 'Ready' } : f),
    }), 'Submitted for review', data.tasks.find(t => t.id === finding.scanId));
  }
  return <Button primary onClick={submit}>Submit for review</Button>;
}

export function FindingDetail() {
  const [params] = useSearchParams();
  const { state } = useLocation();
  const id = params.get('id');
  const { data, preview, scope, status } = useWorkspace();
  const [remote, setRemote] = useState(null);
  const [tab, setTab] = useState('Overview');
  const local = data.findings.find(row => row.id === id);
  useEffect(() => {
    if (preview || status !== 'Connected' || !/^\d+$/.test(id)) return;
    const controller = new AbortController();
    const options = { signal: controller.signal };
    Promise.all([api.getFinding(id, options), api.getPlaybook(id, options)])
      .then(([record, book]) => {
        if (!controller.signal.aborted) setRemote({ ...liveFinding(record), book });
      })
      .catch(error => {
        if (!controller.signal.aborted) setRemote({ id, error: errorText(error) });
      });
    return () => controller.abort();
  }, [preview, id, status]);
  const record = remote?.id === id && !remote.error && status === 'Connected' ? remote : local;
  const from = /^\/function\/(findings|tasks\/detail)(\?|$)/.test(state?.from) ? state.from : '/function/findings';
  const back = <Link className="os-row os-link" to={from}><LuArrowLeft />{from.startsWith('/function/tasks') ? 'Task' : 'Findings'}</Link>;
  if (!record || (scope && record.account !== scope)) return <>{back}<Empty>{remote?.error || (status === 'Connecting' ? 'Loading finding…' : 'Finding unavailable in this scope.')}</Empty></>;
  const task = data.tasks.find(t => t.id === record.scanId);
  const report = [record.ruleName, record.ruleId, record.resourceName, record.description, record.remediation].filter(Boolean).join('\n\n');
  return <div className="os-page">
    {back}
    <PageTitle title={record.ruleName} description={record.resourceName}>
      <Badge>{record.severity}</Badge><Badge>{record.status}</Badge><ReviewButton finding={record} />
    </PageTitle>
    <Tabs label="Finding detail" options={['Overview', 'Evidence', 'Remediation', 'Verification', 'Report']} value={tab} onChange={setTab} />
    {tab === 'Overview' && <>
      <Card title="Description"><p>{record.description}</p></Card>
      <Card title="Found by"><Facts items={[
        ['Task', task ? <Link className="os-link" to={taskLink(task.id)}>{task.name}</Link> : record.scanId],
        ['Rule', record.ruleId], ['Category', record.category], ['Detected', formatDate(record.detectedAt)],
      ]} /></Card>
    </>}
    {tab === 'Evidence' && <Card title="Resource evidence" className="os-stack">
      <Facts items={[['Resource group', record.resourceGroup], ['Type', record.resourceType || record.category], ['Subscription', record.account]]} />
      <pre>{record.resourceId}</pre>
      {record.frameworks && <pre>{JSON.stringify(record.frameworks, null, 2)}</pre>}
    </Card>}
    {tab === 'Remediation' && <Card title="Remediation playbook" className="os-stack">
      <p>{record.remediation || 'No recommendation recorded.'}</p>
      {record.book?.portalSteps.map((step, i) => <p key={i}>{i + 1}. {typeof step === 'string' ? step : JSON.stringify(step)}</p>)}
      <ReviewButton finding={record} />
    </Card>}
    {tab === 'Verification' && <Card title="Verification" className="os-stack">
      <Badge>{record.verification}</Badge>
      {record.book?.validationSteps.map((step, i) => <p key={i}>{typeof step === 'string' ? step : JSON.stringify(step)}</p>)}
      <Link className="os-link" to="/function/tasks">View assessment history</Link>
    </Card>}
    {tab === 'Report' && <Card title="Finding report" actions={<Copy text={report} />}><pre>{report}</pre></Card>}
  </div>;
}
