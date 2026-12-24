import { useEffect, useState } from 'react';
import { LuBookOpen, LuChartNoAxesCombined, LuPlug, LuPlus, LuSearch, LuWrench } from 'react-icons/lu';
import { api } from '../utils/api';
import { errorText } from './live';
import { useWorkspace } from './workspace';
import { formatDate, matches } from './catalog';
import { Badge, Button, Card, Empty, Field, FormActions, LocalNotice, Modal, PageTitle, Search, Select, Setting, Switch, Table, Tabs } from './ui';
import { AddCard, AgentTags, Bindings, RemoveItem } from './RegistryControls';

const titles = { skills: 'skill', tools: 'custom tool', servers: 'MCP server' };

function RegistryForm({ item, collection, close, onSave, found }) {
  const { data, preview, save } = useWorkspace();
  const [bindings, setBindings] = useState(item.bindings || []);
  const [enabled, setEnabled] = useState(item.enabled ?? true);
  const [transport, setTransport] = useState(item.transport || 'HTTP');
  const [servers, setServers] = useState(item.servers || []);
  const [body, setBody] = useState(item.body || '');
  const [error, setError] = useState('');
  const [tab, setTab] = useState('Configuration');
  const isTool = collection === 'tools';
  const isSkill = collection === 'skills';
  const isServer = collection === 'servers';
  const builtIn = isTool && item.id && item.kind !== 'Custom';
  const label = builtIn ? 'tool' : titles[collection];
  function submit(event) {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(event.currentTarget));
    const name = fields.name.trim();
    if (!name || data[collection].some(row => row.id !== item.id && row.name.toLowerCase() === name.toLowerCase())) {
      setError('Use a unique name.');
      setTab('Configuration');
      return;
    }
    const entry = { ...item, ...fields, name, bindings, enabled };
    if (isTool) entry.kind = item.kind || 'Custom';
    if (isSkill) Object.assign(entry, { servers, body });
    if (isServer) entry.transport = transport;
    const id = save(collection, entry, 'Saved ' + name);
    onSave?.(id);
    close();
  }
  async function readFile(event) {
    const file = event.target.files[0];
    if (!file) return;
    if (file.size > 64000) {
      setError('Use a Markdown file under 64 KB.');
      return;
    }
    try {
      setBody(await file.text());
      setError('');
    } catch {
      setError('Unable to read this file.');
    }
  }
  return <Modal drawer close={close} title={(item.id ? 'Edit ' : isServer ? 'Add ' : 'Create ') + label}>
    {(isSkill || isServer) && <Tabs label="Editor" options={['Configuration', isSkill ? 'Linked MCP' : 'Tools']} value={tab} onChange={setTab} />}
    <form onSubmit={submit} onInvalid={() => setTab('Configuration')}>
      <div className="os-stack" hidden={tab !== 'Configuration'}>
        <Field label="Name" name="name" maxLength="80" required defaultValue={item.name} readOnly={!!builtIn}
          pattern={isTool ? '[a-zA-Z_][a-zA-Z0-9_]*' : '.*\\S.*'} hint={isTool && !builtIn ? 'Use letters, digits and underscores.' : undefined} />
        {isServer && <Field label="Transport"><Select label="Transport" options={['HTTP', 'SSE', 'stdio']} value={transport} onChange={setTransport} /></Field>}
        <Field label={isTool ? 'Tool description' : 'Description'}>
          <textarea rows={4} name="description" defaultValue={item.description} maxLength="2000" required={!isServer} />
        </Field>
        {isSkill && <>
          <Field label="Import Markdown" type="file" accept=".md,.txt,text/plain,text/markdown" onChange={readFile} />
          <Field label="Instructions"><textarea rows={8} value={body} onChange={e => setBody(e.target.value)} maxLength="64000" /></Field>
        </>}
        {isTool && !builtIn && <Field label="Parameters" hint="Describe the inputs for this catalog entry.">
          <textarea rows={4} name="parameters" maxLength="2000" defaultValue={item.parameters} /></Field>}
        <Bindings items={data.agents} value={bindings} onChange={setBindings} label="Visibility by agent" />
        <Setting title="Enabled"><Switch checked={enabled} onChange={setEnabled} label="Enabled" /></Setting>
      </div>
      {tab === 'Linked MCP' && <Bindings items={data.servers} value={servers} onChange={setServers} label="Linked MCP servers" />}
      {tab === 'Tools' && (found?.tools.length ? found.tools.map(tool => <Setting key={tool.name} title={tool.name} description={tool.description}>
        <Badge>{tool.allowed ? 'Available to agents' : 'Not allowed by server'}</Badge></Setting>)
        : <Empty>{preview ? 'No tools discovered. Server connections are managed outside this console.' : found?.error || 'No tools discovered.'}</Empty>)}
      <p className="os-info">{preview ? 'Local catalog only. Exclude credentials and confidential content.'
        : isSkill ? 'Exclude credentials and confidential content.' : builtIn ? 'This tool is part of OpenShield.'
          : 'The server connects this entry by its name, using the address and credential in its own configuration. Do not enter them here.'}</p>
      {error && <p role="alert" className="tone-error">{error}</p>}
      <FormActions close={close} />
    </form>
  </Modal>;
}

export function MCP() {
  const { data, preview, save, sessionId } = useWorkspace();
  const [edit, setEdit] = useState(null);
  const [states, setStates] = useState({});
  const [failed, setFailed] = useState('');
  const wanted = data.servers.filter(item => item.enabled).map(item => item.id + item.name).join();
  const signedIn = Boolean(data.session);
  useEffect(() => {
    if (preview || !signedIn || !wanted) return;
    const controller = new AbortController();
    // A new entry reaches the server a moment after it appears here.
    const timer = setTimeout(() => api.getConsoleServers(false, { signal: controller.signal, timeoutMs: 60000 }).then(found => {
      setStates(found);
      setFailed('');
    }, failure => {
      if (!controller.signal.aborted) setFailed(errorText(failure));
    }), 500);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [preview, signedIn, wanted, sessionId]);
  const state = item => !item.enabled ? 'Off' : states[item.id]?.state || (preview || failed ? 'Disconnected' : 'Connecting');
  return <div className="os-page">
    <PageTitle title="MCP" description="Model Context Protocol servers and agent visibility." />
    <LocalNotice />
    <div className="os-grid os-registry">
      <AddCard onClick={() => setEdit({ enabled: false })}>Add MCP</AddCard>
      {data.servers.map(item => <Card key={item.id} title={item.name} icon={LuPlug} actions={
        <Switch label={'Enable ' + item.name} checked={item.enabled} onChange={enabled => save('servers', { ...item, enabled }, 'Updated MCP entry')} />
      }>
        <div className="os-stack">
          <div className="os-row"><Badge>{item.transport}</Badge><Badge>{state(item)}</Badge><small>{(item.enabled && states[item.id]?.tools.filter(tool => tool.allowed).length) || 0} tools</small></div>
          <p>{(item.enabled && (states[item.id]?.error || failed)) || item.description
            || (item.enabled && states[item.id]?.tools.map(tool => tool.name).join(', ')) || 'No tools discovered.'}</p>
          <AgentTags item={item} />
          <div className="os-between"><Button onClick={() => setEdit(item)}>Configure</Button><RemoveItem item={item} collection="servers" /></div>
        </div>
      </Card>)}
    </div>
    {edit && <RegistryForm collection="servers" item={edit} found={states[edit.id]} close={() => setEdit(null)} />}
  </div>;
}

export function Tools() {
  const { data, preview } = useWorkspace();
  const [edit, setEdit] = useState(null);
  const [query, setQuery] = useState('');
  const [tab, setTab] = useState('System tools');
  const custom = tab === 'Custom tools';
  const visible = data.tools.filter(item => custom === (item.kind === 'Custom') &&
    matches(query, item.name, item.description, ...data.agents.filter(agent => item.bindings.includes(agent.id)).map(agent => agent.name)));
  return <div className="os-page">
    <PageTitle title="Tools"><Search placeholder="Search tool name, description, agent…" value={query} onChange={setQuery} /></PageTitle>
    <LocalNotice />
    <Tabs label="Tool registry" value={tab} options={['System tools', 'Custom tools']} onChange={setTab} />
    <Card title={<>{tab} <Badge>{visible.length}</Badge></>} actions={custom && <Button primary icon={LuPlus} onClick={() => setEdit({})}>Create custom tool</Button>}>
      <div className="os-grid os-registry">
        {visible.map(item => <button className="os-card os-selectable os-stack" key={item.id} onClick={() => setEdit(item)}>
          <span className="os-row"><LuWrench /><code>{item.name}</code>{!item.enabled && <Badge>Disabled</Badge>}
            {!preview && custom && !data.connected.tools?.includes(item.id) && <Badge>Not connected on server</Badge>}</span>
          <span className="os-muted">{item.description}</span>
          <AgentTags item={item} />
          <small>{item.kind} · {data.calls.filter(call => call.tool === item.name).length} calls</small>
        </button>)}
      </div>
      {!visible.length && <Empty>{query ? 'No matching tools.' : 'No custom tools yet.'}</Empty>}
    </Card>
    {edit && <RegistryForm collection="tools" item={edit} close={() => setEdit(null)} />}
    {custom && visible.length > 0 && <Card title="Manage custom tools">
      {visible.map(item => <Setting title={item.name} key={item.id}><RemoveItem item={item} collection="tools" /></Setting>)}
    </Card>}
  </div>;
}

export function Skills() {
  const { data } = useWorkspace();
  const [edit, setEdit] = useState(null);
  const [search, setSearch] = useState('');
  const [selected, select] = useState('');
  const current = data.skills.find(item => item.id === selected);
  const calls = data.calls.filter(call => call.skill && (!current || current.id === call.skill));
  const rows = data.skills.filter(skill => matches(search, skill.name, skill.description));
  const unused = data.skills.filter(item => !calls.some(call => call.skill === item.id));
  return <div className="os-page">
    <PageTitle title="Skill"><Button icon={LuPlus} onClick={() => setEdit({})}>Create skill</Button></PageTitle>
    <LocalNotice />
    <div className="os-split">
      <Card title="Skill library" icon={LuBookOpen}>
        <div className="os-stack">
          <Search value={search} onChange={setSearch} placeholder="Search skills" />
          <div className="os-choices">
            <button className={!current ? 'chosen' : ''} onClick={() => select('')}><LuChartNoAxesCombined />Overview</button>
            {rows.map(item => <button key={item.id} className={current === item ? 'chosen' : ''} onClick={() => select(item.id)}>
              <LuBookOpen />{item.name}</button>)}
            {!rows.length && <p>No matching skills.</p>}
          </div>
        </div>
      </Card>
      <div className="os-stack">
        {current ? <Card title={current.name} actions={<div className="os-row"><Button onClick={() => setEdit(current)}>Edit</Button>
          <RemoveItem item={current} collection="skills" after={() => select('')} /></div>}>
          <div className="os-stack">
            <p>{current.description}</p>
            <h3>Visibility by agent</h3><AgentTags item={current} />
            <h3>Linked MCP</h3>
            <p>{data.servers.filter(server => current.servers?.includes(server.id)).map(server => server.name).join(', ') || 'None'}</p>
            <h3>Instructions</h3><pre>{current.body || current.description}</pre>
          </div>
        </Card> : <Card title="Skill library overview">
          <div className="os-three">
            {[['Skills', data.skills.length], ['Calls', calls.length], ['Unused skills', unused.length]].map(([label, value]) =>
              <div className="os-card" key={label}><p>{label}</p><h2>{value}</h2></div>)}
          </div>
          {data.skills.map(item => <Setting title={item.name} description={item.description} key={item.id}>
            <Button icon={LuSearch} aria-label={'Inspect ' + item.name} onClick={() => select(item.id)} />
          </Setting>)}
        </Card>}
        <Card title="Call history">
          <Table label="Skill calls" columns={[[ 'Time', row => formatDate(row.time)], ['Skill', 'skill'], ['Agent', 'agent'], ['Status', 'status']]} rows={calls} empty="No skill calls recorded." />
        </Card>
      </div>
    </div>
    {edit && <RegistryForm collection="skills" item={edit} close={() => setEdit(null)} onSave={select} />}
  </div>;
}
