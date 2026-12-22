import { useCallback, useEffect, useRef, useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { LuArrowLeft, LuBan, LuPause, LuPlay, LuRefreshCw, LuSearch } from 'react-icons/lu';
import { api } from '../utils/api';
import { findingLink, formatDate, runLink } from './catalog';
import { actionText, codeText, errorText, isActive, liveRun, stepText } from './live';
import { useWorkspace } from './workspace';
import { Badge, Button, Card, Copy, Empty, Facts, Field, FormActions, Modal, PageTitle, Table, Tabs } from './ui';
import { OtherScope } from './Findings';

const containers = '/blobServices/default/containers/';
const storageAccount = /^\/subscriptions\/[^/]+\/resourceGroups\/[^/]+\/providers\/Microsoft\.Storage\/storageAccounts\/[^/]+/i;
const bucketId = /^(arn:aws[a-z-]*:s3:::|\/\/storage\.googleapis\.com\/)([^/]+)$/;
const canOperate = session => ['operator', 'admin'].includes(session?.role);

export function InvestigateButton({ finding }) {
  const { data, preview } = useWorkspace();
  const [open, setOpen] = useState(false);
  if (preview || !canOperate(data.session) || !(storageAccount.test(finding.resourceId || '') || bucketId.test(finding.resourceId || ''))) return null;
  return <>
    <Button icon={LuSearch} onClick={() => setOpen(true)}>{bucketId.test(finding.resourceId) ? 'Investigate bucket' : 'Investigate container'}</Button>
    {open && <NewInvestigation finding={finding} close={() => setOpen(false)} />}
  </>;
}

export function NewInvestigation({ close, finding }) {
  const { data, notify, refresh, scope, setScope } = useWorkspace();
  const [account] = useState(storageAccount.exec(finding?.resourceId || '')?.[0] || '');
  const bucket = bucketId.exec(finding?.resourceId || '')?.[2];
  const [profiles, setProfiles] = useState([]);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const request = useRef(null);
  const navigate = useNavigate();
  useEffect(() => {
    const controller = new AbortController();
    // Without profiles the form still offers the checks that need no model.
    api.getModelProfiles({ signal: controller.signal }).then(setProfiles).catch(() => {});
    return () => controller.abort();
  }, []);
  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    const form = new FormData(event.currentTarget);
    const body = {
      ...(bucket ? { account: finding.account, resource_id: finding.resourceId }
        : { resource_id: form.get('account').trim().replace(/\/$/, '') + containers + form.get('container').trim() }),
      goal: form.get('goal').trim(), model_profile: form.get('profile') || null,
      limits: { minutes: Number(form.get('minutes')), attempts: Number(form.get('attempts')), model_calls: Number(form.get('model_calls')) },
      ...(finding ? { finding_id: Number(finding.id) } : {}),
    };
    // Resending the same form reuses its key, so a lost response cannot start a second run.
    const text = JSON.stringify(body);
    if (request.current?.text !== text) request.current = { text, key: crypto.randomUUID() };
    setBusy(true);
    setError('');
    try {
      const run = await api.createInvestigation(body, { headers: { 'Idempotency-Key': request.current.key } });
      notify('Investigation requested');
      if (scope && scope !== liveRun(run).account) setScope('');
      refresh();
      close();
      navigate(runLink(run.run_id));
    } catch (failure) {
      setError(failure.status === 400 ? 'Check the storage account ID and container name.' : errorText(failure));
      setBusy(false);
    }
  }
  return <Modal title={bucket ? 'Investigate a bucket' : 'Investigate a blob container'} close={close}>
    <form onSubmit={submit}>
      <p>{bucket ? 'Reads the settings of ' + bucket + ' to check public access.' : 'Reads one Azure container and its storage account to check anonymous access.'} Nothing is changed.</p>
      {data.worker?.available === false && <p className="os-info" role="status">No worker is available. The run stays queued until one starts.</p>}
      {!bucket && <><Field label="Storage account resource ID" name="account" required maxLength={400} defaultValue={account} autoComplete="off"
        hint="In the Azure portal: storage account, Overview, JSON View." />
      <Field label="Container name" name="container" required maxLength={63} autoComplete="off"
        defaultValue={finding?.resourceId?.split(/\/containers\//i)[1] || ''} /></>}
      <Field label="Goal"><textarea name="goal" required maxLength={1000}
        defaultValue={'Check whether this ' + (bucket ? 'bucket' : 'container') + ' allows anonymous access and propose a fix.'} /></Field>
      <Field label="Model analysis" hint={profiles.length ? 'The checks and proposal never depend on a model.' : 'No model profile is configured on the server.'}>
        <select name="profile"><option value="">None, checks only</option>
          {profiles.map(profile => <option key={profile.id} value={profile.id}>{profile.name} · {profile.model}</option>)}</select>
      </Field>
      <details className="os-group"><summary>Limits</summary><div className="os-three">
        <Field label="Minutes" name="minutes" type="number" min="1" max="1440" defaultValue="30" required />
        <Field label="Attempts per step" name="attempts" type="number" min="1" max="10" defaultValue="3" required />
        <Field label="Model calls" name="model_calls" type="number" min="1" max="20" defaultValue="4" required />
      </div></details>
      {error && <p role="alert" className="tone-error">{error}</p>}
      <FormActions close={close} submit={busy ? 'Requesting…' : 'Start investigation'} disabled={busy} />
    </form>
  </Modal>;
}

export function List({ title, items }) {
  return <><h3>{title}</h3><ul className="os-list">{items.map(item => <li key={item}>{item}</li>)}</ul></>;
}

export function ProposalFacts({ proposal }) {
  const { content } = proposal;
  const { target } = content;
  return <Facts items={[
    ...(target.provider === 'azure' ? [['Container', target.container], ['Storage account', target.account], ['Resource group', target.group]]
      : [['Bucket', target.container], ['Account', target.account]]),
    ['Observed anonymous access', content.observed.public_access], ['Proposed anonymous access', 'None (private)'],
    ['Version', proposal.version], ['Expires', formatDate(proposal.expires_at)],
  ]} />;
}

function Proposal({ proposal, run, reload }) {
  const { data, notify } = useWorkspace();
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  const { content } = proposal;
  const ownRequest = [run.requested_by, run.refreshed_by].includes(data.session?.subject) && !run.self_approval_allowed;
  const open = !proposal.decision && proposal.current && run.status === 'completed';
  const canCheck = canOperate(data.session) && (['verification_pending', 'failed'].includes(proposal.action_status)
    || (proposal.action_status === 'blocked' && proposal.write_attempts > 0));
  async function act(name, call, message) {
    if (busy) return;
    setBusy(name);
    setError('');
    try {
      await call();
      notify(message);
      setNote('');
    } catch (failure) {
      setError(errorText(failure));
    }
    await reload();
    setBusy('');
  }
  const decide = decision => act(decision, () => api.decideProposal(proposal, decision, note.trim()),
    decision === 'approved' ? 'Approved. The worker will apply it.' : 'Proposal rejected');
  const [label, explanation] = actionText(proposal);
  return <Card title={'Proposal version ' + proposal.version} className="os-stack" actions={<Badge tone={proposal.action_status || 'pending'}>{label}</Badge>}>
    <ProposalFacts proposal={proposal} />
    {explanation && <p className="os-info" role="status">{explanation}</p>}
    <List title="Impact" items={content.impact} />
    <List title="Not known" items={content.unknowns} />
    <List title="Recovery" items={content.recovery} />
    <details className="os-group" open={!run.apply_available && open}><summary>Make this change yourself</summary>
      <div className="os-code"><code>{content.manual_command}</code><Copy text={content.manual_command} /></div>
      <p>Then collect the evidence again on this page to check the result.</p>
    </details>
    {proposal.decision && <Facts items={[['Decision', proposal.decision], ['Decided by', proposal.decided_by],
      ['Decided', formatDate(proposal.decided_at)], ['Note', proposal.note],
      ...(proposal.applied_at ? [['Applied', formatDate(proposal.applied_at)]] : []),
      ...(proposal.verified_at ? [['Verified', formatDate(proposal.verified_at)]] : [])]} />}
    {open && (data.session?.role !== 'admin' ? <p>An admin can approve or reject this proposal.</p> : <>
      {!run.apply_available && <p className="os-info">This deployment is not configured to change cloud settings, so the proposal cannot be approved here.</p>}
      {ownRequest && <p>You requested this investigation, so another admin must approve the change. You can still reject it.</p>}
      <Field label="Decision note" hint="Required. Stored with the decision.">
        <textarea value={note} maxLength={2000} onChange={event => setNote(event.target.value)} /></Field>
      <p>Approving changes the live {content.target.provider === 'azure' ? 'container' : 'bucket'} <strong>{content.target.container}</strong>. The worker checks that it has not changed first.</p>
      <div className="os-row">
        <Button disabled={!!busy || !note.trim()} onClick={() => decide('rejected')}>{busy === 'rejected' ? 'Recording…' : 'Reject'}</Button>
        <Button primary disabled={!!busy || !note.trim() || ownRequest || proposal.expired || !run.apply_available} onClick={() => decide('approved')}>
          {busy === 'approved' ? 'Recording…' : 'Approve and apply'}</Button>
      </div>
    </>)}
    {canCheck && <div><Button icon={LuRefreshCw} disabled={!!busy}
      onClick={() => act('check', () => api.checkProposal(proposal.proposal_id), 'Check requested')}>Check again</Button></div>}
    {error && <p role="alert" className="tone-error">{error}</p>}
  </Card>;
}

function Controls({ run, reload }) {
  const { data, notify } = useWorkspace();
  const [busy, setBusy] = useState(false);
  if (!canOperate(data.session)) return null;
  async function send(command, message) {
    setBusy(true);
    try {
      await api.controlInvestigation(run.run_id, command);
      notify(message);
    } catch (failure) {
      notify(errorText(failure));
    }
    await reload();
    setBusy(false);
  }
  const active = ['queued', 'running'].includes(run.status);
  const changing = ['approved', 'applying', 'applied'].includes(run.action_status);
  return <div className="os-row">
    {active && <Button icon={LuPause} disabled={busy} onClick={() => send('pause', 'Investigation paused')}>Pause</Button>}
    {run.status === 'paused' && <Button icon={LuPlay} primary disabled={busy} onClick={() => send('resume', 'Investigation resumed')}>Resume</Button>}
    {(active || run.status === 'paused') && <Button icon={LuBan} disabled={busy} onClick={() => send('cancel', 'Investigation cancelled')}>Cancel</Button>}
    {!active && run.status !== 'paused' && <Button icon={LuRefreshCw} disabled={busy || changing}
      onClick={() => send('refresh', 'Collecting the evidence again')}>Collect evidence again</Button>}
  </div>;
}

export function InvestigationDetail() {
  const { data, preview, scope, setScope, sessionId } = useWorkspace();
  const [params, setParams] = useSearchParams();
  const id = params.get('run');
  const tab = params.get('tab') || 'Overview';
  const [loaded, setLoaded] = useState(null);
  const latest = useRef('');
  const load = useCallback(async signal => {
    latest.current = id;
    try {
      const run = await api.getInvestigation(id, { signal });
      if (latest.current === id && !signal?.aborted) setLoaded({ id, run });
    } catch (failure) {
      // Keep showing the last evidence if a later refresh fails.
      if (latest.current === id && !signal?.aborted) setLoaded(current => ({ id, run: current?.id === id ? current.run : null, error: errorText(failure) }));
    }
  }, [id]);
  const run = loaded?.id === id ? loaded.run : null;
  const changing = ['approved', 'applying', 'applied'].includes(run?.action_status);
  const moving = run ? changing || ['queued', 'running'].includes(run.status) : false;
  useEffect(() => {
    if (preview) return;
    const controller = new AbortController();
    load(controller.signal);
    const timer = moving ? setInterval(() => load(controller.signal), 3000) : null;
    return () => {
      controller.abort();
      clearInterval(timer);
    };
  }, [preview, load, moving, sessionId]);
  const back = <Link className="os-row os-link" to="/function/tasks"><LuArrowLeft />Tasks</Link>;
  if (!run) return <>{back}<Empty>{preview ? 'Investigations need a connected server.' : loaded?.id === id && loaded.error ? loaded.error : 'Loading investigation…'}</Empty></>;
  const row = liveRun(run);
  if (scope && row.account !== scope) return <>{back}<OtherScope show={() => setScope('')} /></>;
  const check = run.check_result?.message;
  const analysis = run.steps.find(step => step.step === 'analysis');
  return <div className="os-stack">
    {back}
    <PageTitle title={row.name} description={row.account}>
      <Badge tone={row.tone}>{row.status}</Badge><Controls run={run} reload={load} />
    </PageTitle>
    <Tabs options={['Overview', 'Proposal', 'Evidence', 'Sessions']} label="Investigation details" value={tab}
      onChange={value => setParams({ run: id, tab: value })} />
    {loaded.error && <p role="alert" className="tone-error">{loaded.error} Showing the last loaded state.</p>}
    {isActive(row) && data.worker?.available === false && <p className="os-info" role="status">No worker is available. The run continues when one starts.</p>}
    {run.status === 'stopped' && <div className="os-alert" role="alert"><p>This run stopped early. {codeText(run.stop_reason)}</p>
      <p>Evidence collected before that is kept.</p></div>}
    {tab === 'Overview' && <>
      <Card title="Result" className="os-stack">
        <p>{check || 'The check has not run yet.'}</p>
        <Facts items={[['Issue', <Badge tone={run.issue === 'open' ? 'failed' : run.issue === 'closed' ? 'verified' : 'low'}>{row.outcome}</Badge>],
          ['Goal', run.goal], ['Requested by', run.requested_by], ['Created', formatDate(run.created_at)],
          ['Finished', run.completed_at ? formatDate(run.completed_at) : 'Not finished'],
          ['Limits', run.limits.minutes + ' minutes, ' + run.limits.attempts + ' attempts per step, ' + run.model_calls + ' of ' + run.limits.model_calls + ' model calls used']]} />
        <pre>{run.resource_id}</pre>
        {run.finding_id && <Link className="os-link" to={findingLink(run.finding_id)}>View the scan finding</Link>}
        {run.proposals.length > 0 && <div><Button primary onClick={() => setParams({ run: id, tab: 'Proposal' })}>View proposal</Button></div>}
      </Card>
      <Card title="Coverage"><Table label="Coverage" paginate={false} rows={run.steps.map(step => ({ ...step, id: step.step }))} columns={[
        ['Step', step => stepText(step.step)],
        ['State', step => <Badge tone={{ done: 'completed', gap: 'failed', skipped: 'low' }[step.status] || 'pending'}>
          {{ done: 'Done', gap: 'Missing', skipped: 'Not needed', pending: 'Waiting' }[step.status]}</Badge>],
        ['Detail', step => step.detail.code ? codeText(step.detail.code) : step.status === 'pending' && step.attempts > 0 && isActive(row) ? 'Attempt ' + step.attempts : ''],
      ]} /></Card>
      {analysis.detail.text && <Card title={'Model analysis · ' + analysis.detail.profile}><p>{analysis.detail.text}</p>
        <p className="os-info">Written by a model from the evidence on this page. It did not decide the result or the proposal.</p></Card>}
    </>}
    {tab === 'Proposal' && (run.proposals.length ? run.proposals.map(proposal => proposal.current || proposal.decision
      ? <Proposal key={proposal.proposal_id} proposal={proposal} run={run} reload={load} />
      : <p key={proposal.proposal_id}>Version {proposal.version} was replaced before anyone decided it.</p>)
      : <Empty>{isActive(row) ? 'A proposal appears if the check finds an issue.' : 'This run produced no proposal.'}</Empty>)}
    {tab === 'Evidence' && (run.evidence.length ? run.evidence.map(item => <Card key={item.evidence_id} title={stepText(item.operation)} className="os-stack">
      <Facts items={[['Collected', formatDate(item.collected_at)], ['Used for', { before: 'State before the change', after: 'Verification after the change', model: 'Model analysis' }[item.purpose] || 'Investigation']]} />
      <pre>{JSON.stringify(item.observed, null, 2)}</pre><p>{item.limits}</p>
    </Card>) : <Empty>No evidence collected yet.</Empty>)}
    {tab === 'Sessions' && <Table label="Session events" rows={run.events.toReversed().map(event => ({ ...event, id: event.event_id }))} columns={[
      ['Time', event => formatDate(event.occurred_at)], ['Event', event => event.event.replaceAll('_', ' ')],
      ['Detail', event => [event.detail.step && stepText(event.detail.step), codeText(event.detail.code || event.detail.reason), event.detail.note].filter(Boolean).join(' · ')],
      ['Actor', 'actor'],
    ]} />}
  </div>;
}
