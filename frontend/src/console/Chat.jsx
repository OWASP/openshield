import { useEffect, useRef, useState } from 'react';
import { LuAtSign, LuBot, LuMessageSquare, LuPlus, LuSend, LuSquare } from 'react-icons/lu';
import { apiFetch } from '../utils/api';
import { errorText } from './live';
import { useWorkspace } from './workspace';
import { Badge, Button, Modal, Search, Select } from './ui';
import { matches } from './catalog';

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

export function Chat() {
  const { data, preview, update, scope, assessed } = useWorkspace();
  // The agent answers for one Azure subscription.
  const unsupported = !preview && assessed && assessed.provider !== 'Azure';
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
  const roles = preview ? data.agents.map(item => item.name) : ['Main'];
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
  async function send(event) {
    event.preventDefault();
    const question = text.trim();
    if (!question || busy || unsupported) return;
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
    let result;
    try {
      result = preview ? sampleReply(question, data) : await apiFetch('/agent/query', {
        method: 'POST', signal: controller.signal, timeoutMs: 90000,
        body: JSON.stringify({ question, subscription_id: assessed?.accountId }),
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
      model: preview ? 'Sample summary' : 'Server default',
    };
    const reply = { role: 'assistant', text: result?.answer || 'The question failed.', names, confidence: result?.confidence };
    update(current => ({
      ...current, calls: [...calls, ...current.calls],
      recordings: current.settings.recording ? [recording, ...current.recordings] : current.recordings,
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
          <p>{preview ? 'Explore sample findings and task summaries.' : 'Ask about ' + (assessed ? 'Azure ' + assessed.name : 'your Azure posture') + '. Each question runs independently.'}</p>
          <Button onClick={() => { setText('Summarise critical findings'); input.current.focus(); }}>Summarise critical findings</Button>
        </div>}
        {thread?.messages.map((message, i) => <div key={i} className={'os-message' + (message.role === 'user' ? ' mine' : '')}>
          {message.names?.length > 0 && <details><summary>{message.names.length} reported tools</summary>
            {message.names.map((name, index) => <Badge key={index}>{name}</Badge>)}</details>}
          {message.text}{message.confidence && <p>Confidence · {message.confidence}</p>}
        </div>)}
        {busy && <p role="status">Waiting for an answer…</p>}
      </div>
      {error && <p role="alert" className="tone-error">{error}</p>}
      {unsupported && <p className="os-info" role="status">Chat covers Azure environments. Choose an Azure environment to ask a question.</p>}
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
          <small>{preview ? 'Sample summaries' : 'Server model'} · Tab history only</small>
          {busy ? <Button icon={LuSquare} onClick={() => { request.current?.abort(); setError('Stopped waiting for an answer.'); }}>Stop</Button>
            : <Button icon={LuSend} primary type="submit" disabled={!text.trim() || unsupported}>Send</Button>}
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
