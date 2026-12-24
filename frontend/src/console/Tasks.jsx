import { useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { LuArchive, LuArrowLeft, LuArrowUpDown, LuPause, LuPencil, LuPin, LuPlay, LuPlus, LuSearch, LuSettings2, LuTags } from 'react-icons/lu';
import { api } from '../utils/api';
import { findingLink, formatDate, matches, taskLink, unique } from './catalog';
import { pollScan } from '../utils/scanPolling';
import { coverageFacts, errorText, inventoryTarget, isActive, liveFinding, liveTask } from './live';
import { useWorkspace } from './workspace';
import { Badge, Button, Card, Copy, Empty, Facts, Field, FormActions, Modal, PageTitle, Refresh, Search, Select, Table, Tabs } from './ui';
import { InvestigationDetail, NewInvestigation } from './Investigations';
import { FindingTable, OtherScope, ReviewButton } from './Findings';

const templates = {
  'Storage review': ['Storage', 'Review public access and encryption for storage accounts.'],
  'Identity audit': ['Identity', 'Review privileged role assignments and unused identities.'],
  'Network baseline': ['Network', 'Review public endpoints and network security controls.'],
};
const categories = ['Storage', 'Identity', 'Network', 'Database', 'Compute', 'KeyVault', 'Compliance'];

const scanTarget = account => account?.provider === 'Azure' ? account.accountId : account?.id;

export function NewTask({ close, initialAccount }) {
  const { data, save, preview, scope, refresh, notify, setScope } = useWorkspace();
  const [template, setTemplate] = useState('');
  const [name, setName] = useState('');
  const [description, setDescription] = useState('');
  const [category, setCategory] = useState(categories[0]);
  const scannable = data.accounts.filter(a => preview || a.capabilities.includes('scan'));
  const initial = scannable.find(a => a.id === (initialAccount || scope)) || scannable[0];
  const [account, setAccount] = useState((preview ? scope || initial?.id : scanTarget(initial)) || '');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [requestedTest, setAttack] = useState(false);
  const readOnly = inventoryTarget(account, data.accounts);
  const attack = requestedTest && !readOnly;
  const requestKey = useRef(null);
  const navigate = useNavigate();
  function applyTemplate(value) {
    setTemplate(value);
    if (value) {
      setName(value);
      setCategory(templates[value][0]);
      setDescription(templates[value][1]);
    }
  }
  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    const form = new FormData(event.currentTarget);
    if (!preview) {
      setBusy(true);
      try {
        // Resending the same account reuses its key, so a lost response cannot start a second scan.
        const target = account.trim();
        const wanted = target + (attack ? ' attack' : '');
        if (requestKey.current?.wanted !== wanted) requestKey.current = { wanted, value: crypto.randomUUID() };
        const result = await api.triggerScan(target, { attackTest: attack, headers: { 'Idempotency-Key': requestKey.current.value } });
        notify('Scan requested · ' + result.scan_id);
        if (scope && scope !== (target.includes(':') ? target : 'azure:' + target).toLowerCase()) setScope('');
        refresh();
        close();
        navigate(taskLink(result.scan_id));
      } catch (err) {
        setError(errorText(err));
        setBusy(false);
      }
      return;
    }
    const linked = form.getAll('linked');
    if (linked.length > 8) { setError('Choose up to eight linked tasks.'); return; }
    const goals = form.get('goals').split('\n').map(value => value.trim()).filter(Boolean);
    const task = {
      name: name.trim(), category, description: description.trim(), account, linked,
      id: crypto.randomUUID(), status: 'Idle', started: new Date().toISOString(), progress: 0,
      goals: (goals.length ? goals : [name.trim()]).map(text => ({ text, done: false })),
      scope: form.get('scope'), rules: form.getAll('rules'), timeout: Number(form.get('timeout')),
      profile: form.get('profile'), heartbeat: Number(form.get('heartbeat')),
    };
    save('tasks', task, 'Task created');
    if (scope && account !== scope) setScope('');
    close();
    navigate(taskLink(task.id));
  }
  return <Modal wide={preview} title={preview ? 'New task' : 'New scan'} close={close}>
    <form onSubmit={submit}>
      {preview ? <>
        <Field label="Task template"><Select label="Task template" options={Object.keys(templates)}
          all="Start from scratch" value={template} onChange={applyTemplate} /></Field>
        <div className="os-two">
          <Field label="Name" required maxLength={120} value={name} onChange={e => setName(e.target.value)} placeholder="Cloud posture review" />
          <Field label="Category"><Select label="Category" value={category} options={categories} onChange={setCategory} /></Field>
        </div>
        <Field label="Description"><textarea value={description} onChange={e => setDescription(e.target.value)} maxLength={2000} /></Field>
        <Field label="Goals" hint="One goal per line"><textarea name="goals" maxLength={3000} placeholder="Check the storage policy" /></Field>
        <div className="os-two">
          <Field label="Cloud account"><Select label="Cloud account" options={data.accounts.map(a => [a.id, a.name])} value={account} onChange={setAccount} /></Field>
          <Field label="Resource scope" name="scope" placeholder="Resource group or tag" />
        </div>
        <fieldset><legend>Rule categories</legend>
          <div className="os-row">{categories.map(rule => <label key={rule} className="os-check">
            <input type="checkbox" name="rules" value={rule} />{rule}</label>)}</div>
        </fieldset>
        <details className="os-group"><summary>Linked tasks and advanced settings</summary>
          <div className="os-stack">
            {data.tasks.filter(t => t.account === account).map(t => <label className="os-check" key={t.id}>
              <input name="linked" type="checkbox" value={t.id} />{t.name}</label>)}
            <Field label="Model profile"><select name="profile"><option value="">Follow default config</option>
              {data.profiles.map(p => <option key={p.id} value={p.id}>{p.name}</option>)}</select></Field>
            <div className="os-two">
              <Field name="timeout" label="Timeout (minutes)" type="number" defaultValue={data.settings.timeout} min="1" max="1440" required />
              <Field name="heartbeat" label="Heartbeat (seconds)" type="number" defaultValue="30" min="5" max="3600" required />
            </div>
          </div>
        </details>
        <p>Creates a sample task in this tab. No cloud scan will run.</p>
      </> : <>
        <p>Choose an authorized Azure subscription, AWS account, Contabo customer or Google Cloud project. The server checks your role and scope.</p>
        {data.worker && !data.worker.available && <WorkerNotice />}
        <Field label="Account" value={account} onChange={e => { setAccount(e.target.value); setAttack(false); }} disabled={busy}
          list="scan-accounts" autoComplete="off" hint="Use an Azure subscription ID, aws:123456789012, contabo:customer-id or gcp:my-project. A blank account uses the deployment default." />
        <datalist id="scan-accounts">{scannable.map(a => <option key={a.id} value={scanTarget(a)} />)}</datalist>
        {readOnly && <p className="os-info">Inventory scans are read-only. Contabo requires a customer pinned on the worker.</p>}
        {data.session?.role === 'admin' && !readOnly && <>
          <label className="os-check"><input type="checkbox" checked={attack} disabled={busy} onChange={e => setAttack(e.target.checked)} />
            Attack test: I am authorized to test this account</label>
          {attack && <p className="os-info">Tries from the internet to reach what the scan finds exposed. It opens connections and asks for file lists without signing in. It does not log in, open files or change anything.</p>}
        </>}
      </>}
      {error && <p role="alert" className="tone-error">{error}</p>}
      <FormActions close={close} submit={preview ? 'Create task' : busy ? 'Requesting…' : 'Request scan'} disabled={busy || (preview && (!name.trim() || !account))} />
    </form>
  </Modal>;
}

function WorkerNotice() {
  return <p className="os-info" role="status">No scan worker is available. A requested scan stays queued until a worker starts.</p>;
}

function TaskControls({ task, detail = false }) {
  const { save, preview } = useWorkspace();
  const [renaming, rename] = useState(false);
  if (!preview) return null;
  const running = task.status === 'Running';
  function patch(changes, message) {
    save('tasks', { ...task, ...changes }, message);
  }
  return <div className="os-row">
    {task.archived ? <Button onClick={() => patch({ archived: false }, 'Task restored')}>Restore</Button> : <>
      <Button icon={LuPencil} aria-label="Rename task" onClick={() => rename(true)} />
      <Button icon={LuPin} aria-label="Pin task" aria-pressed={!!task.pinned} onClick={() => patch({ pinned: !task.pinned }, task.pinned ? 'Unpinned' : 'Pinned')} />
      {task.status !== 'Completed' && <Button icon={running ? LuPause : LuPlay}
        onClick={() => patch({ status: running ? 'Paused' : 'Running' }, running ? 'Sample task paused' : 'Sample task running')}>
        {running ? 'Pause' : task.status === 'Idle' ? 'Start' : 'Resume'}</Button>}
      {detail && <Button onClick={() => patch({ timeout: (task.timeout || 30) + 15 }, 'Extended by 15 minutes')}>+15m</Button>}
      <Button icon={LuArchive} aria-label="Archive task" disabled={running} title={running ? 'Pause before archiving' : 'Archive'}
        onClick={() => patch({ archived: true }, 'Task archived')} />
    </>}
    {renaming && <Modal title="Rename task" close={() => rename(false)}>
      <form onSubmit={e => {
        e.preventDefault();
        const name = new FormData(e.currentTarget).get('name').trim();
        if (name) { patch({ name }, 'Task renamed'); rename(false); }
      }}>
        <Field name="name" label="Name" defaultValue={task.name} required maxLength={120} />
        <FormActions close={() => rename(false)} />
      </form>
    </Modal>}
  </div>;
}

function ClientReport({ close }) {
  const { data } = useWorkspace();
  const [selected, setSelected] = useState([]);
  const [result, setResult] = useState(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const accounts = data.accounts.filter(a => ['AWS', 'Azure', 'Contabo', 'GCP'].includes(a.provider));
  async function submit(event) {
    event.preventDefault();
    const form = new FormData(event.currentTarget);
    const list = key => String(form.get(key) || '').split(',').map(item => item.trim()).filter(Boolean);
    const plan = {
      client: form.get('client').trim(),
      max_scan_age_days: Number(form.get('days')),
      targets: selected.map(account => {
        const target = { account, name: form.get('name-' + account).trim(), critical: form.has('critical-' + account) };
        for (const field of ['owner', 'environment']) {
          const value = form.get(field + '-' + account).trim();
          if (value) target[field] = value;
        }
        const expected = form.get('expected-' + account);
        if (expected) target.expected_servers = Number(expected);
        const regions = list('regions-' + account);
        if (regions.length) target.regions = regions;
        target.required_controls = list('controls-' + account);
        return target;
      }),
    };
    setBusy(true);
    setError('');
    try {
      const report = await api.clientReport(plan);
      setResult({ report, plan });
    } catch (failure) {
      setError(failure.status === 400 ? 'Check unique target names, approved regions and control IDs.' : errorText(failure));
    } finally { setBusy(false); }
  }
  return <Modal title="Client report" close={close} wide>
    {result ? <div className="os-stack">
      <div className="os-row"><Badge>{result.report.status}</Badge><Copy label="Copy report" text={result.report.text} /></div>
      <pre>{result.report.text}</pre>
      <details><summary>Reuse the plan with the CLI</summary>
        <p>The plan contains account identifiers. Save it privately as client.json.</p>
        <Copy label="Copy plan" text={JSON.stringify(result.plan, null, 2)} />
      </details>
    </div> : <form onSubmit={submit}>
      <p>Select only approved accounts. The report uses saved scans and the labels you enter. Keep identifiers and secrets out of labels.</p>
      <div className="os-two">
        <Field label="Client name" name="client" required maxLength={120} />
        <Field label="Maximum scan age in days" name="days" type="number" min="1" max="999999" defaultValue="7" required />
      </div>
      {!accounts.length && <Empty>No authorized cloud accounts are available.</Empty>}
      {accounts.map(({ id, provider }) => <div className="os-stack" key={id}>
        <label className="os-check"><input type="checkbox" checked={selected.includes(id)} disabled={busy}
          onChange={e => setSelected(e.target.checked ? [...selected, id] : selected.filter(ref => ref !== id))} />{id}</label>
        {selected.includes(id) && <div className="os-two">
          <Field label="Target name" name={'name-' + id} required maxLength={120} placeholder="Orders" />
          <Field label="Owner" name={'owner-' + id} maxLength={120} placeholder="Platform team" />
          <Field label="Environment" name={'environment-' + id} maxLength={120} placeholder="Production" />
          <label className="os-check"><input name={'critical-' + id} type="checkbox" />Business critical</label>
          {['AWS', 'Contabo'].includes(provider) &&
            <Field label="Expected servers" type="number" min="0" name={'expected-' + id} placeholder="Optional" />}
          {provider === 'AWS' && <Field label="Approved AWS regions" name={'regions-' + id} placeholder="All enabled regions"
            hint="Separate region names with commas." />}
          <Field label="Required controls" name={'controls-' + id} placeholder="Optional" hint="Separate control IDs with commas." />
        </div>}
      </div>)}
      {error && <p role="alert" className="tone-error">{error}</p>}
      <FormActions close={close} disabled={busy || !selected.length} submit={busy ? 'Preparing…' : 'Create report'} />
    </form>}
  </Modal>;
}

export function Tasks() {
  const { data, preview, settings, known, status: connection } = useWorkspace();
  const [modal, setModal] = useState('');
  const [query, setQuery] = useState('');
  const [status, setStatus] = useState('');
  const [category, setCategory] = useState('');
  const [archive, setArchive] = useState('Active');
  const [sort, setSort] = useState('started');
  const [direction, setDirection] = useState(-1);
  const close = () => setModal('');
  const canInvestigate = !preview && ['operator', 'admin'].includes(data.session?.role);
  // Investigations are listed with scans. The sample workspace has none.
  const all = [...(data.runs || []), ...data.tasks];
  const filtered = all.filter(task => Boolean(task.archived) === (archive === 'Archived') &&
    matches(query, task.name, task.id, task.account, task.description) && (!status || status === task.status) &&
    (!category || category === task.category));
  function heading(key, text) {
    return <button className="os-row" onClick={() => {
      setDirection(key === sort ? -direction : 1);
      setSort(key);
    }}>{text}<LuArrowUpDown size={12} /></button>;
  }
  const sorted = filtered.sort((a, b) => Number(!!b.pinned) - Number(!!a.pinned) ||
    direction * (sort === 'started' ? Date.parse(a.started) - Date.parse(b.started) :
      String(a[sort]).localeCompare(String(b[sort]), 'en', { numeric: true })));
  return <div className="os-stack">
    <PageTitle title="Tasks" description={preview ? 'Assessments across cloud accounts' : 'Latest cloud scans and investigations'}>
      {preview && <Button icon={LuSettings2} aria-label="Task concurrency settings" onClick={() => setModal('concurrency')} />}
      <Button icon={LuTags} aria-label="Task categories" onClick={() => setModal('category')} />
      {!preview && data.session?.role && <Button onClick={() => setModal('report')}>Client report</Button>}
      <Refresh />{canInvestigate && <Button icon={LuSearch} onClick={() => setModal('investigate')}>New investigation</Button>}
      <Button icon={LuPlus} primary onClick={() => setModal('create')}>{preview ? 'New task' : 'New scan'}</Button>
    </PageTitle>
    <div className="os-row">
      <Search value={query} onChange={setQuery} placeholder="Search tasks" />
      <Select label="Status" value={status} all="All statuses" onChange={setStatus} options={unique(all, 'status')} />
      <Select label="Category" value={category} all="All categories" onChange={setCategory} options={unique(all, 'category')} />
      {preview && <Tabs label="Task list" options={['Active', 'Archived']} value={archive} onChange={setArchive} />}
    </div>
    {!preview && data.worker?.available === false && all.some(isActive) && <WorkerNotice />}
    {!known('scans') ? <Empty>{connection === 'Connecting' ? 'Loading scans…' : 'Scans are unavailable. Sign in or retry.'}</Empty> : <Table label="Tasks" rows={sorted}
      empty={all.length ? 'No matching records.' : 'No scans yet. Request one to start.'} columns={[
      [heading('id', 'ID'), t => t.id.slice(0, 8)],
      [heading('name', 'Task'), t => <Link className="os-truncate" to={t.link || taskLink(t.id)}>{t.pinned && '★ '}{t.name}</Link>],
      ['Category', 'category'], [heading('status', 'Status'), t => <Badge tone={t.tone}>{t.status}</Badge>],
      [preview ? 'Progress' : 'Result', t => preview ? <div className="os-row">
        <progress max="100" value={t.progress} />{t.progress}%</div> : typeof t.total === 'number' ? t.total + (t.total === 1 ? ' finding' : ' findings') : t.total ?? 'N/A'],
      [heading('started', 'Created at'), t => formatDate(t.started)],
      ['Actions', t => <div className="os-row"><Link to={t.link || taskLink(t.id)} className="os-link">Details</Link><TaskControls task={t} /></div>],
    ]} />}
    {modal === 'create' && <NewTask close={close} />}
    {modal === 'report' && <ClientReport close={close} />}
    {modal === 'investigate' && <NewInvestigation close={close} />}
    {modal === 'category' && <Modal title="Task categories" close={close}><div className="os-choices">
      {unique(all, 'category').map(c => <button key={c} onClick={() => { setCategory(c); close(); }}>{c}
        <Badge>{all.filter(t => t.category === c).length}</Badge></button>)}
      {!all.length && <Empty>No categories in this scope</Empty>}
    </div></Modal>}
    {modal === 'concurrency' && <Modal title="Task concurrency limit" close={close}>
      <form onSubmit={e => {
        e.preventDefault();
        settings({ concurrency: Number(new FormData(e.currentTarget).get('count')) }, 'Limit saved');
        close();
      }}>
        <Field label="Concurrent sample tasks" type="number" name="count" min="1" max="20" required defaultValue={data.settings.concurrency} />
        <FormActions close={close} />
      </form>
    </Modal>}
  </div>;
}

function Goals({ task }) {
  const { save } = useWorkspace();
  const [goal, setGoal] = useState('');
  function replace(goals) {
    const progress = Math.round(100 * goals.filter(item => item.done).length / goals.length);
    const status = progress === 100 ? 'Completed' : task.status === 'Completed' ? 'Idle' : task.status;
    save('tasks', { ...task, progress, goals, status }, 'Goals updated');
  }
  return <Card title="Goal management" className="os-stack">
    {task.goals.map((g, i) => <label key={i} className="os-check">
      <input type="checkbox" checked={g.done} onChange={() => replace(task.goals.map((item, index) =>
        i === index ? { ...item, done: !g.done } : item))} />{g.text}
    </label>)}
    <form onSubmit={e => {
      e.preventDefault();
      if (goal.trim()) { replace([...task.goals, { text: goal.trim(), done: false }]); setGoal(''); }
    }}>
      <div className="os-row"><input aria-label="New goal" placeholder="Add a goal" value={goal} onChange={e => setGoal(e.target.value)} />
        <Button type="submit" icon={LuPlus} disabled={!goal.trim()}>Add</Button></div>
    </form>
  </Card>;
}

export function TaskDetail() {
  const [params] = useSearchParams();
  return params.has('run') ? <InvestigationDetail /> : <ScanDetail />;
}

function ScanDetail() {
  const [params, setParams] = useSearchParams();
  const { data, preview, scope, setScope, sessionId, refresh } = useWorkspace();
  const requested = params.get('id');
  const [remote, setRemote] = useState(null);
  const listed = data.tasks.find(t => t.id === requested);
  const polled = remote?.id === requested && !remote.failure ? remote : null;
  const task = polled || listed;
  const tab = params.get('tab') || 'Overview';
  const [result, setResult] = useState(null);
  const id = task?.id;
  const finished = ['Completed', 'Incomplete'].includes(task?.status);
  const refreshed = useRef(refresh);
  useEffect(() => { refreshed.current = refresh; });
  // Read the scan by ID so an older one, outside the latest 100, still opens from its URL.
  useEffect(() => {
    if (preview || !requested) return;
    const controller = new AbortController();
    const show = scan => { if (!controller.signal.aborted) setRemote(liveTask(scan)); };
    const options = { signal: controller.signal };
    api.getScan(requested, options).then(async scan => {
      if (!scan) return setRemote({ id: requested, failure: 'This scan does not exist or is outside your accounts.' });
      show(scan);
      if (!isActive(liveTask(scan))) return;
      const last = await pollScan({ scanId: requested, getScan: api.getScan, requestOptions: options, onProgress: show });
      if (last && !controller.signal.aborted) refreshed.current();
    }).catch(error => {
      if (!controller.signal.aborted) setRemote(current => current?.id === requested && !current.failure
        ? current : { id: requested, failure: errorText(error) });
    });
    return () => controller.abort();
  }, [preview, requested, sessionId]);
  useEffect(() => {
    if (preview || !id || !finished) return;
    const controller = new AbortController();
    api.getFindings({ scan_id: id }, { signal: controller.signal }).then(rows => {
      if (!controller.signal.aborted) setResult({ id, rows: rows.map(liveFinding) });
    }).catch(error => {
      if (!controller.signal.aborted) setResult({ id, error: errorText(error) });
    });
    return () => controller.abort();
  }, [id, preview, finished, sessionId]);
  const back = <Link className="os-row os-link" to="/function/tasks"><LuArrowLeft />Tasks</Link>;
  if (!task) return <>{back}<Empty>{remote?.id === requested && remote.failure ? remote.failure
    : preview || !requested ? 'Task unavailable in this scope.' : 'Loading scan…'}</Empty></>;
  if (scope && task.account !== scope) return <>{back}<OtherScope show={() => setScope('')} /></>;
  const findings = !preview && result?.id === id && result.rows ? result.rows : data.findings.filter(f => f.scanId === id);
  const events = data.activity.filter(event => event.task === id);
  const attackResult = !preview && finished && task.attack;
  const evidence = preview || finished;
  const coverage = coverageFacts(task.coverage);
  const limited = !preview && finished && result?.id === id && result.rows && findings.length < task.total;
  const resources = preview ? data.assets.filter(a => a.account === task.account && (task.rules?.length ? task.rules.includes(a.category) : task.category === a.category))
    : [...new Map(findings.map(f => [f.resourceId, { id: f.resourceId, name: f.resourceName, category: f.category, resourceGroup: f.resourceGroup }])).values()];
  const report = ['# ' + task.name, task.description, task.status,
    ...coverage.map(([label, value]) => label + ' · ' + value),
    ...(task.failedRules?.length ? ['Unresolved controls · ' + task.failedRules.join(', ')] : []),
    ...(limited ? ['Only ' + findings.length + ' of ' + task.total + ' findings are shown.'] : []),
    ...task.goals.map(g => (g.done ? '[x] ' : '[ ] ') + g.text),
    ...(attackResult ? attackText(attackResult) : []),
    ...findings.map(f => '## ' + f.severity + ' · ' + f.ruleName + '\n' + f.resourceName + '\n' + f.remediation)].join('\n\n');
  return <div className="os-stack">
    {back}
    <PageTitle title={task.name} description={task.account}><Badge>{task.status}</Badge><TaskControls task={task} detail /></PageTitle>
    <Tabs options={['Overview', ...(attackResult ? ['Attack test'] : []), 'Sessions', 'Findings', 'Scope', 'Report', 'Reverify']} label="Task details" value={tab}
      onChange={value => setParams({ id, tab: value })} />
    {!preview && result?.id === id && result.error && <p role="alert">{result.error}</p>}
    {!preview && isActive(task) && <p className="os-info" role="status">{task.status === 'Queued'
      ? 'Waiting for a scan worker.' : 'A worker is scanning this account.'} This page updates when the scan finishes.</p>}
    {!preview && task.status === 'Queued' && data.worker?.available === false && <WorkerNotice />}
    {task.status === 'Failed' && <div className="os-alert" role="alert"><p>This scan failed, so it has no results. {task.error}</p>
      <p>Findings from the last completed scan are unchanged.</p></div>}
    {task.status === 'Incomplete' && <p className="os-alert" role="alert">Some evidence is missing. This task retains verified findings.
      Account totals still use the last completed scan. Review coverage and retry after resolving failed reads.</p>}
    {limited && <p className="os-alert" role="status">Showing {findings.length} of {task.total} findings. The report contains the displayed subset.</p>}
    {!preview && task.status === 'Completed' && !task.failedRules?.length && !task.coverage?.score_withheld && result?.id === id && result.rows?.length === 0 &&
      <p className="os-info" role="status">This scan completed and reported no findings.</p>}
    {!preview && finished && task.failedRules?.length > 0 && <p className="os-alert" role="alert">
      This result is incomplete. OpenShield could not read everything for {task.failedRules.length === 1 ? 'this check' : 'these checks'}: {task.failedRules.slice(0, 12).join(', ')}{task.failedRules.length > 12 ? ' and more' : ''}. Check the permissions of the scanning identity.</p>}
    {tab === 'Overview' && <>
      <Card title="Overview" className="os-stack">
        <p>{task.description}</p>
        <Facts items={[['Category', task.category], ['Created', formatDate(task.started)], ['Findings', task.total ?? (evidence ? findings.length : 'Not available')],
          ...(preview ? [] : [['Completed', task.completed ? formatDate(task.completed) : 'Not completed']]),
          ...(preview ? [['Timeout', (task.timeout || 30) + ' min'], ['Scope', task.scope || task.account],
            ['Model', data.profiles.find(p => p.id === task.profile)?.name || 'Follow default config']] : [])]} />
        {task.linked?.map(link => <Link className="os-link" key={link} to={taskLink(link)}>{data.tasks.find(t => t.id === link)?.name}</Link>)}
      </Card>
      {coverage.length > 0 && <Card title="Coverage"><Facts items={coverage} /></Card>}
      {preview && <Goals task={task} />}
    </>}
    {tab === 'Attack test' && attackResult && <AttackResult report={attackResult} findings={findings} />}
    {tab === 'Sessions' && <Table rows={events} columns={[[ 'Time', e => formatDate(e.time)], ['Type', 'type'], ['Event', 'message']]} empty="No session events for this task." />}
    {tab === 'Findings' && (evidence ? <FindingTable rows={findings} grouped /> : <Empty>Findings appear after the scan completes.</Empty>)}
    {tab === 'Scope' && <Table rows={resources} columns={[[ 'Resource', 'name'], ['Resource group', 'resourceGroup'], ['Category', 'category']]} />}
    {tab === 'Report' && (preview || (result?.id === id && result.rows)
      ? <Card title="Assessment report" actions={<Copy text={report} />}><pre>{report}</pre></Card>
      : <Empty>The report is available once the scan and its findings have loaded.</Empty>)}
    {tab === 'Reverify' && <Card title="Verification history">
      {findings.map(f => <SettingRow key={f.id} finding={f} />)}
      {!findings.length && <Empty>{evidence ? 'No findings to verify.' : 'Findings appear after the scan completes.'}</Empty>}
      {!preview && <p>Run a new scan from Tasks to collect updated evidence.</p>}
    </Card>}
  </div>;
}

const outcomes = { open: ['Reached', 'critical'], closed: ['Not reached', 'success'], not_tested: ['Not tested', 'medium'] };

const attackText = report => report.routes.map(route => '## ATTACK ROUTE · ' + route.severity + ' · ' + route.title + '\n'
  + route.steps.map((step, index) => index + 1 + '. ' + step).join('\n') + '\n' + route.note + '\nCause: ' + route.cause + '\nFix: ' + route.fix);

function AttackResult({ report, findings }) {
  const link = row => {
    const finding = findings.find(item => item.ruleId === row.rule_id && item.resourceId === row.resource_id);
    return finding ? <Link className="os-link" to={findingLink(finding.id)}>{row.rule_name || 'Open the finding to fix it'}</Link> : row.rule_name || row.cause;
  };
  return <>
    {report.routes.map(route => <Card key={route.title + route.steps[1]} title={route.title} className="os-stack" actions={<Badge>{route.severity}</Badge>}>
      <ol className="os-list">{route.steps.map(step => <li key={step}>{step}</li>)}</ol>
      <p>{route.note}</p>
      <Facts items={[['Cause', route.cause], ['Fix', route.fix]]} />
      <div>{link(route)}</div>
    </Card>)}
    {!report.routes.length && <p className="os-info" role="status">No attack route was confirmed. This covers only the tests listed below.</p>}
    <Card title="Tests">
      <Table label="Attack tests" rows={report.tests.map((row, index) => ({ ...row, id: index }))} empty="The scan found nothing that this test covers." columns={[
        ['Result', row => <Badge tone={outcomes[row.outcome][1]}>{outcomes[row.outcome][0]}</Badge>],
        ['Asset', row => row.asset || row.resource_name], ['Target', row => row.target || 'None'], ['Finding', link], ['Detail', 'detail'],
      ]} />
    </Card>
    <Card title="Possible backdoors">
      <p>Access that an intruder could use to come back. Confirm that each one is yours.</p>
      <Table label="Possible backdoors" rows={report.persistence.map((row, index) => ({ ...row, id: index }))} empty="The scan reported none of the access it checks for." columns={[
        ['Severity', row => <Badge>{row.severity}</Badge>], ['Resource', 'resource_name'], ['Finding', link], ['What to do', 'detail'],
      ]} />
    </Card>
  </>;
}

function SettingRow({ finding }) {
  return <div className="os-between os-setting">
    <span>{finding.ruleName}</span><Badge>{finding.verification}</Badge><ReviewButton finding={finding} />
  </div>;
}
