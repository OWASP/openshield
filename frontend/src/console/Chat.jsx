import { useEffect, useRef, useState } from 'react';
import { LuAtSign, LuBot, LuMessageSquare, LuPlus, LuSend, LuSquare } from 'react-icons/lu';
import { Link } from 'react-router';
import { api, apiFetch } from '../utils/api';
import { List, ProposalFacts } from './Investigations';
import { errorText, isFixRequest } from './live';
import { useWorkspace } from './workspace';
import { Badge, Button, Modal, Search, Select } from './ui';
import { matches, runLink } from './catalog';

function startTimer() {
  const started = performance.now();
  return () => Math.round(performance.now() - started);
}

function sampleReply(question, data) {
  const terms = question.toLowerCase();
  if (terms.includes('task') || terms.includes('scan')) {
    const active = data.tasks.filter(t => t.status === 'Running');
    return { answer: active.length + ' running tasks in this scope.\n' + active.map(t => t.name).join('\n'), tools_used: ['list_scans'] };
  }
  const filtered = data.findings.filter(f => !terms.includes('critical') || f.severity === 'CRITICAL');
  const examples = filtered.slice(0, 4).map(f => f.severity + ' · ' + f.resourceName + '\n' + f.ruleName + '\n' + f.remediation);
  return {
    answer: 'Sample summary · ' + filtered.length + ' matching findings in this scope.\n\n' + examples.join('\n\n'),
    tools_used: ['get_findings'],
  };
}

// "Fix it" approves only what this conversation already shows. With nothing on
// screen it lists the open proposals and approves none of them.
async function fix(message, shown, scope, options) {
  const list = async text => {
    const open = (await api.getOpenProposals(options)).filter(row => !scope || row.provider + ':' + row.subscription_id === scope);
    return { proposals: open, answer: text + (open.length
      ? open.length > 1 ? 'These proposals are waiting for a decision. Choose one.' : 'This proposal is waiting for a decision. Say “fix it” to approve it.'
      : 'No proposal is waiting for a decision in this scope.') };
  };
  if (!shown.length) return list('Nothing was approved. ');
  try {
    const { proposal } = await api.fixDisplayed(message, shown, options);
    return { proposals: [], link: runLink(proposal.run_id) + '&tab=Proposal',
      answer: 'Approved. The worker checks the container again, applies the change once, then reruns the original check.' };
  } catch (failure) {
    if (['proposal_expired', 'proposal_replaced', 'proposal_mismatch', 'already_decided', 'none_displayed'].includes(failure.reason)) {
      return list(errorText(failure) + ' Nothing was approved. ');
    }
    if (failure.reason === 'ambiguous') return { proposals: shown, answer: errorText(failure) };
    throw failure;
  }
}

function ProposalCard({ proposal, choose }) {
  return <div className="os-card os-stack">
    <ProposalFacts proposal={proposal} />
    <List title="Impact" items={proposal.content.impact} />
    <List title="Not known" items={proposal.content.unknowns} />
    <div className="os-row"><Link className="os-link" to={runLink(proposal.run_id) + '&tab=Proposal'}>View evidence and recovery</Link>
      {choose && <Button onClick={choose}>Choose this one</Button>}</div>
  </div>;
}

export function Chat() {
  const { data, preview, update, refresh, scope, assessed, known, sessionId } = useWorkspace();
  // Without these, a question would go to another account or agent than the one shown.
  const loading = !preview && sessionId && !(known('accounts') && known('console'));
  // The agent answers for one account: the selected one, or the one assessed last.
  const target = assessed || data.accounts.filter(account => account.synced)
    .sort((a, b) => Date.parse(b.synced) - Date.parse(a.synced))[0];
  const [selected, select] = useState('');
  const [text, setText] = useState('');
  const [filter, setFilter] = useState('');
  const [agent, setAgent] = useState('Main');
  const [busy, setBusy] = useState(false);
  const [references, setReferences] = useState(false);
  const [query, setQuery] = useState('');
  const [error, setError] = useState('');
  const request = useRef(null);
  const scroll = useRef(null);
  const input = useRef(null);
  const thread = data.conversations.find(c => c.id === selected);
  const roles = data.agents.length ? data.agents.filter(item => !item.disabled).map(item => item.name) : ['Main'];
  const records = [...data.tasks.map(t => t.name), ...data.findings.map(f => f.ruleName + ' (' + f.resourceName + ')')];
  useEffect(() => () => request.current?.abort(), []);
  useEffect(() => {
    scroll.current.scrollTop = scroll.current.scrollHeight;
  }, [thread, busy]);
  function start(conversation) {
    select(conversation?.id || '');
    setAgent(conversation?.agent || 'Main');
    setText('');
    setError('');
    input.current?.focus();
  }
  function reference(label) {
    setText(value => (value.replace(/@$/, '') + '@' + label + ' ').slice(0, 4000));
    setReferences(false);
    setQuery('');
    input.current?.focus();
  }
  function choose(proposal) {
    const reply = { role: 'assistant', text: 'Say “fix it” to approve this change.', proposals: [proposal] };
    update(current => ({
      ...current, conversations: current.conversations.map(c => c.id === selected ? { ...c, messages: [...c.messages, reply] } : c),
    }));
  }
  async function send(event) {
    event.preventDefault();
    const question = text.trim();
    if (!question || busy || loading) return;
    const id = thread?.id || crypto.randomUUID();
    const userMessage = { role: 'user', text: question };
    const conversation = {
      id, agent, account: scope, title: thread?.title || question.slice(0, 60),
      messages: [...(thread?.messages || []), userMessage],
    };
    setBusy(true);
    setText('');
    setError('');
    select(id);
    update(current => ({
      ...current, conversations: [conversation, ...current.conversations.filter(row => row.id !== id)],
    }));
    const elapsed = startTimer();
    const controller = new AbortController();
    request.current = controller;
    const fixing = !preview && isFixRequest(question);
    let result;
    try {
      result = fixing ? await fix(question, thread?.messages.findLast(m => m.proposals)?.proposals || [], scope, { signal: controller.signal })
        : preview ? sampleReply(question, data) : await apiFetch('/agent/query', {
        method: 'POST', signal: controller.signal, timeoutMs: 90000,
        body: JSON.stringify({
          question, account: target?.id, session: id, agent: data.agents.find(item => item.name === agent)?.id,
        }),
      });
      if (controller.signal.aborted) return;
    } catch (err) {
      if (controller.signal.aborted) return;
      setError(errorText(err));
      setText(question);
    } finally {
      setBusy(false);
      request.current = null;
    }
    const time = new Date().toISOString();
    const duration = elapsed();
    const names = (result?.tools_used || []).filter(item => typeof item === 'string');
    const calls = names.map(tool => ({
      id: crypto.randomUUID(), account: scope, agent, tool, time, status: 'Reported',
    }));
    const recording = {
      id: crypto.randomUUID(), session: id, account: scope, time, agent, duration, status: result ? 'Success' : 'Failed',
      model: 'Sample summary',
    };
    const reply = { role: 'assistant', text: result?.answer || (fixing ? 'The change was not confirmed.' : 'The question failed.'), names,
      confidence: result?.confidence, proposals: result?.proposals, link: result?.link };
    // The server records tool and model calls. Read them back instead of guessing.
    if (!preview) refresh();
    update(current => ({
      ...current, calls: preview ? [...calls, ...current.calls] : current.calls,
      recordings: preview && current.settings.recording ? [recording, ...current.recordings] : current.recordings,
      conversations: current.conversations.map(c => c.id === id ? { ...c, messages: [...c.messages, reply] } : c),
    }));
  }
  return <div className="os-chat">
    <aside className="os-card os-stack">
      <Button primary icon={LuPlus} onClick={() => start()} disabled={busy}>New conversation</Button>
      <Select label="Filter conversations by agent" options={roles} all="All agents" value={filter} onChange={setFilter} />
      <div className="os-choices">
        {data.conversations.filter(c => !filter || c.agent === filter).map(c =>
          <button key={c.id} disabled={busy} className={selected === c.id ? 'chosen' : ''} onClick={() => start(c)}>
            <LuMessageSquare /><span className="os-truncate">{c.title}</span></button>)}
        {!data.conversations.length && <p>No conversations yet</p>}
      </div>
    </aside>
    <div className="os-thread">
      <div className="os-between">
        <h1 className="os-truncate">{thread?.title || 'Chat'}</h1>
        <Select label="Agent" value={agent} disabled={!!thread || busy} options={roles} onChange={setAgent} />
      </div>
      <div ref={scroll} className="os-messages" role="log">
        {!thread && <div className="os-empty">
          <LuBot size={36} />
          <h2>Start a conversation with {agent}</h2>
          <p>{preview ? 'Explore sample findings and task summaries.' : 'Ask about ' + (assessed ? assessed.provider + ' ' + assessed.name : 'your cloud accounts') + '. Each question runs independently.'}</p>
          <Button onClick={() => { setText('Summarise critical findings'); input.current.focus(); }}>Summarise critical findings</Button>
        </div>}
        {thread?.messages.map((message, i) => <div key={i} className={'os-message' + (message.role === 'user' ? ' mine' : '')}>
          {message.names?.length > 0 && <details><summary>{message.names.length} reported tools</summary>
            {message.names.map((name, index) => <Badge key={index}>{name}</Badge>)}</details>}
          {message.text}{message.confidence && <p>Confidence · {message.confidence}</p>}
          {message.link && <p><Link className="os-link" to={message.link}>Follow the change</Link></p>}
          {message.proposals?.map(proposal => <ProposalCard key={proposal.proposal_id} proposal={proposal}
            choose={message.proposals.length > 1 && i === thread.messages.length - 1 ? () => choose(proposal) : null} />)}
        </div>)}
        {busy && <p role="status">Waiting for an answer…</p>}
      </div>
      {error && <p role="alert" className="tone-error">{error}</p>}
      <form className="os-compose" onSubmit={send}>
        <textarea ref={input} aria-label="Message" placeholder="Type a message, @ to reference records" value={text} maxLength={4000}
          onChange={event => {
            setText(event.target.value);
            if (event.target.value.endsWith('@')) setReferences(true);
          }} onKeyDown={event => {
            const modifier = event.ctrlKey || event.metaKey;
            if (event.key === 'Enter' && !event.shiftKey && !event.nativeEvent.isComposing &&
              (data.settings.sendKey === 'Enter' || modifier)) {
              event.preventDefault();
              event.currentTarget.form.requestSubmit();
            }
          }} />
        <div className="os-between">
          <Button icon={LuAtSign} aria-label="Reference records" onClick={() => setReferences(true)} />
          <small>{preview ? 'Sample summaries · Tab history only' : 'Server model · Private history'}</small>
          {busy ? <Button icon={LuSquare} onClick={() => { request.current?.abort(); setError('Stopped waiting for an answer.'); }}>Stop</Button>
            : <Button icon={LuSend} primary type="submit" disabled={!text.trim() || loading}>Send</Button>}
        </div>
      </form>
    </div>
    {references && <Modal title="Reference a record" close={() => setReferences(false)}>
      <Search value={query} onChange={setQuery} placeholder="Search findings and tasks" />
      <div className="os-choices">{records.filter(r => matches(query, r)).map((label, index) =>
        <button key={index} onClick={() => reference(label)}>{label}</button>)}
        {!records.length && <p>No records in this scope.</p>}</div>
    </Modal>}
  </div>;
}
