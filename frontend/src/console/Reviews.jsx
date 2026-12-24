import { useEffect, useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import { api } from '../utils/api';
import { findingLink, formatDate, taskLink, unique } from './catalog';
import { errorText, liveReview, mergeReviews } from './live';
import { useWorkspace } from './workspace';
import { Badge, Button, Empty, Facts, Field, FormActions, Modal, PageTitle, Refresh, Select, Table } from './ui';

const reviewLink = id => '/system/intercept/approvals?id=' + encodeURIComponent(id);

export function LiveReviewButton({ finding }) {
  const { data, update, notify } = useWorkspace();
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const review = data.approvals.find(row => row.finding === finding.id);
  const link = review && <Link to={reviewLink(review.id)} className="os-link">Review · {review.status}</Link>;
  const canSubmit = ['operator', 'admin'].includes(data.session?.role);
  if (review && review.status !== 'Rejected') return link;
  if (!canSubmit) return link || <small>Submitting for review needs an operator or admin role.</small>;
  async function submit(event) {
    event.preventDefault();
    if (busy) return;
    const note = new FormData(event.currentTarget).get('note').trim();
    setBusy(true);
    setError('');
    try {
      const result = await api.submitReview(finding.id, note);
      update(mergeReviews([liveReview(result.review)]));
      notify(result.outcome === 'created' ? 'Submitted for review' : 'This finding already has an open review');
      setOpen(false);
    } catch (failure) {
      setError(errorText(failure));
    }
    setBusy(false);
  }
  return <>
    {link}
    <Button primary onClick={() => { setError(''); setOpen(true); }}>{review ? 'Submit again' : 'Submit for review'}</Button>
    {open && <Modal title="Submit for review" close={() => setOpen(false)}>
      <form onSubmit={submit}>
        <p>Asks a reviewer to approve or reject the remediation playbook for {finding.resourceName}. No change is made to the resource.</p>
        <Field label="Note for the reviewer"><textarea name="note" maxLength={2000} /></Field>
        {error && <p role="alert" className="tone-error">{error}</p>}
        <FormActions close={() => setOpen(false)} submit={busy ? 'Submitting…' : 'Submit'} disabled={busy} />
      </form>
    </Modal>}
  </>;
}

function ReviewDrawer({ id, close }) {
  const { data, update, notify, sessionId } = useWorkspace();
  const [loaded, setLoaded] = useState(null);
  const [version, setVersion] = useState(0);
  const [note, setNote] = useState('');
  const [busy, setBusy] = useState('');
  const [error, setError] = useState('');
  useEffect(() => {
    const controller = new AbortController();
    api.getReview(id, { signal: controller.signal }).then(row => {
      if (!controller.signal.aborted) setLoaded({ ...liveReview(row), history: row.history });
    }).catch(failure => {
      if (!controller.signal.aborted) setError(errorText(failure));
    });
    return () => controller.abort();
  }, [id, version, sessionId]);
  const review = loaded || data.approvals.find(row => row.id === id);
  const ownRequest = review?.requester === data.session?.subject && !data.selfApproval;
  async function decide(decision) {
    if (busy) return;
    setBusy(decision);
    setError('');
    try {
      const result = await api.decideReview(id, decision, note.trim());
      update(mergeReviews([liveReview(result.review)]));
      notify('Decision recorded · ' + liveReview(result.review).status);
    } catch (failure) {
      setError(errorText(failure));
    }
    // Reload after a refusal too: another reviewer may have decided first.
    setVersion(value => value + 1);
    setBusy('');
  }
  return <Modal title={review?.title || 'Approval record'} drawer close={close}>
    {error && <p role="alert" className="tone-error">{error}</p>}
    {!review ? !error && <Empty>Loading approval record…</Empty> : <>
      <Facts items={[['Status', <Badge>{review.status}</Badge>], ['Resource', review.resource], ['Environment', review.account],
        ['Requested by', review.requester], ['Requested', formatDate(review.time)],
        ...(review.decided ? [['Decided by', review.actor], ['Decided', formatDate(review.decided)]] : [])]} />
      {review.requestNote && <><h3>Request note</h3><p>{review.requestNote}</p></>}
      <h3>Playbook under review</h3><pre>{review.playbook}</pre>
      <div className="os-row"><Link className="os-link" to={findingLink(review.finding)}>View finding</Link>
        <Link className="os-link" to={taskLink(review.task)}>View scan</Link></div>
      {review.note && <><h3>Decision note</h3><p>{review.note}</p></>}
      {review.status === 'Pending' && (data.session?.role !== 'admin'
        ? <p>An admin can approve or reject this request.</p> : <>
          <Field label="Decision note" hint="Required. Stored with the decision.">
            <textarea value={note} maxLength={2000} onChange={event => setNote(event.target.value)} /></Field>
          <p>{ownRequest ? 'You submitted this request, so another reviewer must approve it. You can still reject it. ' : ''}
            Recording a decision does not run the playbook.</p>
          <div className="os-row">
            <Button disabled={!!busy || !note.trim()} onClick={() => decide('rejected')}>{busy === 'rejected' ? 'Recording…' : 'Reject'}</Button>
            <Button primary disabled={!!busy || !note.trim() || ownRequest} onClick={() => decide('approved')}>
              {busy === 'approved' ? 'Recording…' : 'Approve'}</Button>
          </div>
        </>)}
      {loaded && <><h3>Audit trail</h3>
        <Table label="Audit trail" paginate={false} rows={loaded.history.map(row => ({ ...row, id: row.audit_id }))} columns={[
          ['Time', row => formatDate(row.occurred_at)], ['Event', row => row.event.replaceAll('_', ' ')], ['Actor', 'actor'],
        ]} /></>}
    </>}
  </Modal>;
}

export function LiveApprovals() {
  const { data, known, status } = useWorkspace();
  const [params, setParams] = useSearchParams();
  const id = params.get('id');
  const state = params.get('status') || '';
  const [requester, setRequester] = useState('');
  const [actor, setActor] = useState('');
  function set(key, value) {
    const next = new URLSearchParams(params);
    if (value) next.set(key, value);
    else next.delete(key);
    setParams(next, { replace: key !== 'id' });
  }
  const rows = data.approvals.filter(row => (!state || row.status === state)
    && (!requester || row.requester === requester) && (!actor || row.actor === actor));
  return <div className="os-stack">
    <PageTitle title="Approval records" description="Review requests, decisions and their audit trail."><Refresh /></PageTitle>
    {data.runs.some(run => run.waiting) && <div className="os-info"><p>Change proposals waiting for a decision</p>
      {data.runs.filter(run => run.waiting).map(run => <Link key={run.id} className="os-link" to={run.link + '&tab=Proposal'}>{run.name}</Link>)}</div>}
    <div className="os-row">
      <Select label="Approval status" value={state} onChange={value => set('status', value)} options={['Pending', 'Approved', 'Rejected']} all="All statuses" />
      <Select label="Requested by" value={requester} onChange={setRequester} options={unique(data.approvals, 'requester')} all="All requesters" />
      <Select label="Decided by" value={actor} onChange={setActor} options={unique(data.approvals, 'actor')} all="All reviewers" />
    </div>
    {known('reviews') ? <Table label="Approval records" rows={rows} empty="No approval records in this scope." columns={[
      ['Requested', r => formatDate(r.time)],
      ['Request', r => <button className="os-link" onClick={() => set('id', r.id)}>{r.title}</button>],
      ['Resource', 'resource'], ['Severity', r => <Badge>{r.severity}</Badge>], ['Status', r => <Badge>{r.status}</Badge>],
      ['Requested by', 'requester'], ['Decided by', 'actor'],
    ]} /> : <Empty>{status === 'Connecting' ? 'Loading approval records…' : 'Approval records are unavailable. Sign in and retry.'}</Empty>}
    {id && <ReviewDrawer key={id} id={id} close={() => set('id', '')} />}
  </div>;
}
