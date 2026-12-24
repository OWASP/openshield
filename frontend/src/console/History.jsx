import { useState } from 'react';
import { Link } from 'react-router';
import { LuChartColumn, LuDownload, LuGlobe, LuPause, LuPlay } from 'react-icons/lu';
import { exportRows, findingLink, formatDate, groupBy, matches, taskLink, unique } from './catalog';
import { LiveApprovals } from './Reviews';
import { useWorkspace } from './workspace';
import { Badge, Button, Card, Empty, Facts, Field, Modal, PageTitle, Refresh, Search, Select, Switch, Table, Tabs } from './ui';

function TaskName({ id }) {
  const { data } = useWorkspace();
  const task = data.tasks.find(t => t.id === id);
  return task ? <Link className="os-truncate" to={taskLink(id)}>{task.name}</Link> : 'Chat';
}

function TaskFilter({ value, set }) {
  const { data } = useWorkspace();
  return <Select label="Task" all="All tasks" value={value} options={data.tasks.map(t => [t.id, t.name])} onChange={set} />;
}

function Stats({ rows, choose, close }) {
  const stats = groupBy(rows, 'tool').map(([name, calls]) => {
    const failures = calls.filter(call => call.status === 'Failed').length;
    const times = calls.map(call => call.duration).filter(Number.isFinite).sort((a, b) => a - b);
    const percentile = p => times.length ? times[Math.ceil(times.length * p) - 1] + ' ms' : 'N/A';
    return {
      id: name, total: calls.length, failures, rate: failures / calls.length,
      median: percentile(0.50), p95: percentile(0.95),
    };
  }).sort((a, b) => b.rate - a.rate);
  return <Modal title="Tool call stats" wide close={close}>
    <Table label="Tool call stats" rows={stats} columns={[
      ['Tool', row => <button className="os-link" onClick={() => choose(row.id)}>{row.id}</button>],
      ['Calls', 'total'], ['Failed', 'failures'], ['Failure rate', row => (row.rate * 100).toFixed(1) + '%'],
      ['p50', 'median'], ['p95', 'p95'],
    ]} />
  </Modal>;
}

export function Executions() {
  const { data, preview } = useWorkspace();
  const [q, setQ] = useState('');
  const [task, setTask] = useState('');
  const [tool, setTool] = useState('');
  const [status, setStatus] = useState('');
  const [dialog, setDialog] = useState(null);
  const rows = data.calls.filter(call => (!task || call.task === task) && matches(q, call.tool, call.input, call.agent));
  const shown = rows.filter(call => (!tool || call.tool === tool) && (!status || call.status === status));
  return <div className="os-stack">
    <PageTitle title="Tool executions" description={preview ? 'Tool activity across assessments' : 'Tools the agents called on this server'} />
    <div className="os-row">
      <Search value={q} onChange={setQ} placeholder="Search tools / arguments…" />
      <TaskFilter value={task} set={setTask} />
      <Select label="Tool" value={tool} onChange={setTool} all="All tools" options={unique(data.calls, 'tool')} />
      <Select label="Execution status" value={status} onChange={setStatus} all="All statuses" options={['Success', 'Failed', 'Reported']} />
      <Button icon={LuChartColumn} onClick={() => setDialog('stats')}>Stats</Button>
      <span className="os-muted">{shown.length} calls</span>
    </div>
    <Table rows={shown} label="Tool executions" columns={[
      ['Time', call => formatDate(call.time)], ['Task', call => <TaskName id={call.task} />],
      ['Agent', 'agent'], ['Tool', call => <button className="os-link" onClick={() => setDialog(call)}>{call.tool}</button>],
      ['Input', call => call.input || 'Unavailable'], ['Status', call => <Badge>{call.status}</Badge>],
      ['Duration', call => call.duration == null ? 'N/A' : call.duration + ' ms'],
    ]} />
    {dialog === 'stats' ? <Stats rows={rows} choose={name => { setTool(name); setStatus(''); setDialog(null); }} close={() => setDialog(null)} />
      : dialog && <Modal title={dialog.tool} close={() => setDialog(null)} drawer>
        <Facts items={[['Status', dialog.status], ['Agent', dialog.agent], ['Task', <TaskName id={dialog.task} />], ['Time', formatDate(dialog.time)]]} />
        <h3>Input</h3><pre>{dialog.input || 'Arguments were not returned.'}</pre>
      </Modal>}
  </div>;
}

export function Traffic() {
  const { data, preview, settings } = useWorkspace();
  const [tab, setTab] = useState('Exchanges');
  const [query, setQuery] = useState('');
  const [method, setMethod] = useState('');
  const [code, setCode] = useState('');
  const [path, setPath] = useState('');
  const [selected, setSelected] = useState(null);
  const rows = data.traffic.filter(item => matches(query, item.method, item.path, item.code) &&
    (!code || String(item.code) === code) && (!method || item.method === method) && matches(path, item.path));
  return <div className="os-stack">
    <PageTitle title="Traffic" description={preview ? 'Sample API exchanges' : data.session?.role === 'admin' ? 'Requests to this server · Metadata only' : 'Console refresh requests in this tab · Metadata only'}>
      <Switch label="Record request metadata" checked={data.settings.capture} onChange={capture => settings({ capture })} />
      <Badge tone={data.settings.capture ? 'active' : 'off'}>{data.settings.capture ? 'Recording' : 'Off'}</Badge>
      <span className="os-muted">{data.traffic.length} records</span>
      <Button icon={LuDownload} disabled={!rows.length} onClick={() => exportRows(rows, 'exchanges', 'JSON')}>Export JSON</Button>
    </PageTitle>
    <Tabs options={['Exchanges', 'Hooks']} label="Traffic" value={tab} onChange={setTab} />
    {tab === 'Hooks' ? <Card title="Event hooks">
      <p>Review delivery rules for cloud findings and status changes.</p>
      <Link className="os-link" to="/system/notify">Notification channels</Link>
    </Card> : <>
      <div className="os-row">
        <Search value={query} onChange={setQuery} placeholder="Search URL, method or status…" />
        <Select label="Method" all="All methods" value={method} options={unique(data.traffic, 'method')} onChange={setMethod} />
        <Select label="HTTP status" all="All statuses" value={code} options={unique(data.traffic, 'code')} onChange={setCode} />
        <Button onClick={() => { setMethod(''); setQuery(''); setCode(''); setPath(''); }}>Reset</Button>
      </div>
      <details className="os-group"><summary>Advanced filters</summary>
        <Field label="Path contains" placeholder="/api/" value={path} onChange={e => setPath(e.target.value)} />
      </details>
      <Table label="Traffic" rows={rows} columns={[
        ['Time', row => formatDate(row.time)], ['Method', 'method'],
        ['Path', row => <button className="os-link" onClick={() => setSelected(row)}>{row.path}</button>],
        ['Status', row => <Badge tone={row.status}>{row.code}</Badge>], ['Duration', row => row.duration + ' ms'],
      ]} />
    </>}
    {selected && <Modal title="Exchange details" close={() => setSelected(null)} drawer>
      <pre>{selected.method + ' ' + selected.path}</pre>
      <Facts items={[['Time', formatDate(selected.time)], ['Status', selected.code], ['Duration', selected.duration + ' ms']]} />
      <p>Request and response bodies are excluded from the console history.</p>
    </Modal>}
  </div>;
}

export function Browser() {
  const { data, preview } = useWorkspace();
  const address = !preview && data.connected.browser;
  if (address) return <div className="os-page">
    <PageTitle title="Shared browser" description="View a connected cloud console session." />
    <Card title="Browser session" icon={LuGlobe}>
      <p>Your administrator connected a shared browser. It opens in a new tab and asks for its own sign-in.</p>
      <a href={address} target="_blank" rel="noreferrer" className="os-link">Open shared browser</a>
    </Card>
  </div>;
  return <div className="os-page">
    <PageTitle title="Shared browser" description="View a connected cloud console session." />
    <Card title="Browser unavailable" icon={LuGlobe}>
      <p>This OpenShield deployment does not expose shared browser sessions.</p>
      <Link to="/function/assets" className="os-link">View cloud inventory</Link>
    </Card>
  </div>;
}

export function Recordings() {
  const { data, preview, settings } = useWorkspace();
  const [q, setQ] = useState('');
  const [task, setTask] = useState('');
  const [model, setModel] = useState('');
  const [detail, setDetail] = useState(null);
  const rows = data.recordings.filter(r => (!task || r.task === task) && matches(q, r.session, r.id) && matches(model, r.model));
  return <div className="os-stack">
    <PageTitle title="LLM recording" description={preview ? 'Chat request metadata in this tab.' : 'Model call metadata on this server. Message content is never recorded.'}>
      <span>{data.settings.recording ? 'Recording' : 'Off'}</span>
      <Switch label="Record chat metadata" checked={data.settings.recording} onChange={recording => settings({ recording })} />
    </PageTitle>
    <div className="os-row">
      <Search placeholder="Search session ID…" value={q} onChange={setQ} />
      <Search placeholder="Model" value={model} onChange={setModel} />
      <TaskFilter value={task} set={setTask} />
      <Button icon={LuDownload} onClick={() => exportRows(rows, 'model-records', 'JSON')} disabled={!rows.length}>Export</Button>
    </div>
    <Table label="Model calls" rows={rows} empty={data.settings.recording ? 'No recorded calls match your filters.' : 'Recording is off. Enable it to record future chat metadata.'}
      columns={[
        ['Time', row => formatDate(row.time)], ['Session', r => <button className="os-link" onClick={() => setDetail(r)}>{(r.session || r.id).slice(0, 8)}</button>],
        ['Task', r => <TaskName id={r.task} />], ['Agent', 'agent'], ['Model', 'model'],
        ['Latency', r => r.duration + ' ms'], ['Tokens', r => r.tokens ?? 'N/A'], ['Status', r => <Badge>{r.status}</Badge>],
      ]} />
    {detail && <Modal title="Call metadata" close={() => setDetail(null)}><pre>{JSON.stringify(detail, null, 2)}</pre></Modal>}
  </div>;
}

export function Logs() {
  const { data, preview } = useWorkspace();
  const [frozen, setFrozen] = useState(null);
  const [query, setQuery] = useState('');
  const [level, setLevel] = useState('All');
  const [hidden, setHidden] = useState(new Set());
  const rows = (frozen ?? data.activity).filter(row => !hidden.has(row.id) &&
    (level === 'All' || row.level === level) && matches(query, row.type, row.message));
  return <div className="os-stack">
    <PageTitle title="System logs" description={preview ? 'Console activity and API refresh history'
      : 'Stored scan, review, investigation and configuration events, with console activity from this tab'}>
      <Button icon={frozen ? LuPlay : LuPause} onClick={() => setFrozen(frozen ? null : data.activity)}>
        {frozen ? 'Resume' : 'Pause'}</Button>
      <Button onClick={() => setHidden(hidden.size ? new Set() : new Set(data.activity.map(row => row.id)))}>
        {hidden.size ? 'Restore' : 'Clear view'}</Button>
    </PageTitle>
    <div className="os-row">
      <Search value={query} onChange={setQuery} placeholder="Filter text or tag…" />
      <Tabs label="Log severity" options={['All', 'Info', 'Warn', 'Error']} value={level} onChange={setLevel} />
      <small>{rows.length} lines · {rows.filter(row => row.level === 'Warn').length} warnings · {rows.filter(row => row.level === 'Error').length} errors</small>
    </div>
    <section className="os-log" aria-label="Log stream">
      {rows.map(row => <div key={row.id}><time>{formatDate(row.time)}</time>
        <span className={'tone-' + row.level.toLowerCase()}>{row.level}</span><span className="os-muted">{row.type}</span>
        <span>{row.message}</span></div>)}
      {!rows.length && <Empty>No matching events.</Empty>}
    </section>
  </div>;
}

export function ApprovalRecords() {
  const { preview } = useWorkspace();
  return preview ? <SampleApprovals /> : <LiveApprovals />;
}

function SampleApprovals() {
  const { data, update } = useWorkspace();
  const [status, setStatus] = useState('');
  const [actor, setActor] = useState('');
  const [source, setSource] = useState('');
  const [active, setActive] = useState(null);
  const [note, setNote] = useState('');
  const rows = data.approvals.filter(row => (!status || row.status === status) && (!actor || row.actor === actor) && (!source || row.source === source));
  function decide(decision) {
    const decided = new Date().toISOString();
    update(current => ({
      ...current, approvals: current.approvals.map(row => row.id === active.id
        ? { ...row, status: decision, actor: 'Reviewer', decided, note } : row),
      findings: current.findings.map(f => f.id === active.finding ? { ...f, status: decision === 'Approved' ? 'Accepted' : 'Pending' } : f),
    }), 'Sample decision recorded · ' + decision, data.tasks.find(t => t.id === active.task));
    setActive(null);
  }
  return <div className="os-stack">
    <PageTitle title="Approval records" description="Review requests, decisions and their supporting evidence."><Refresh /></PageTitle>
    <div className="os-row">
      <Select label="Approval status" value={status} onChange={setStatus} options={['Pending', 'Approved', 'Rejected']} all="All statuses" />
      <Select label="Decision source" value={source} onChange={setSource} options={unique(data.approvals, 'source')} all="All sources" />
      <Select label="Decided by" value={actor} onChange={setActor} options={unique(data.approvals, 'actor')} all="All actors" />
    </div>
    <Table label="Approval records" rows={rows} columns={[
      ['Time', r => formatDate(r.time)], ['Request', r => <button className="os-link" onClick={() => { setActive(r); setNote(''); }}>{r.title}</button>],
      ['Task', r => <TaskName id={r.task} />], ['Status', r => <Badge>{r.status}</Badge>], ['Source', 'source'], ['Actor', 'actor'],
    ]} />
    {active && <Modal title={active.title} drawer close={() => setActive(null)}>
      <Facts items={[['Status', active.status], ['Requested', formatDate(active.time)], ['Source', active.source], ['Actor', active.actor]]} />
      <h3>Proposed change</h3><p>{active.details}</p>
      <Link className="os-link" to={findingLink(active.finding)}>View finding</Link>
      {active.status === 'Pending' ? <>
        <Field label="Decision note"><textarea value={note} onChange={event => setNote(event.target.value)} /></Field>
        <p>Records a sample decision only. Cloud resources stay unchanged.</p>
        <div className="os-row"><Button onClick={() => decide('Rejected')}>Reject</Button>
          <Button primary onClick={() => decide('Approved')}>Approve</Button></div>
      </> : <p>{active.note} {active.decided && formatDate(active.decided)}</p>}
    </Modal>}
  </div>;
}
