import { useState } from 'react';
import { Link, useNavigate, useSearchParams } from 'react-router';
import { LuArrowLeft, LuBot, LuPlug, LuPlus, LuSave, LuSparkles, LuWrench } from 'react-icons/lu';
import { useWorkspace } from './workspace';
import { agentLink, matches } from './catalog';
import { Badge, Button, Card, Empty, Field, FormActions, LocalNotice, Modal, PageTitle, Search, Select, Setting, Switch, Tabs } from './ui';
import { RemoveItem } from './RegistryControls';

const registries = { MCP: 'servers', Skill: 'skills', Tools: 'tools' };
const sections = ['Config & Prompt', 'Wrap-up Prompt', ...Object.keys(registries), 'Triggers'];
const triggers = ['Manual', 'On message', 'Task completed', 'Finding submitted', 'Review completed', 'Scheduled'];

function CreateAgent({ close }) {
  const { data, save } = useWorkspace();
  const navigate = useNavigate();
  const [error, setError] = useState('');
  function submit(event) {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(event.currentTarget));
    if (data.agents.some(row => row.id === fields.id || row.name.toLowerCase() === fields.name.trim().toLowerCase())) {
      setError('Use a unique name and key.');
      return;
    }
    const id = save('agents', { ...fields, name: fields.name.trim(), kind: 'Custom', prompt: fields.description,
      profile: 'default', turns: 10, timeout: 30, trigger: 'Manual' }, 'Created agent');
    navigate(agentLink(id));
  }
  return <Modal title="Create custom agent" close={close}>
    <form onSubmit={submit}>
      <Field label="Key" name="id" placeholder="compliance_reviewer" pattern="[a-z][a-z0-9_]{0,47}" required hint="Use lowercase letters, numbers and underscores. Start with a letter." />
      <Field label="Name" name="name" maxLength="64" required pattern=".*\S.*" />
      <Field label="Description"><textarea name="description" required maxLength="500" placeholder="Describe this agent’s role." /></Field>
      {error && <p role="alert" className="tone-error">{error}</p>}
      <FormActions close={close} submit="Create" />
    </form>
  </Modal>;
}

export function Agents() {
  const { data } = useWorkspace();
  const [open, setOpen] = useState(false);
  return <div className="os-page">
    <PageTitle title="Agent"><Button primary icon={LuPlus} onClick={() => setOpen(true)}>Create agent</Button></PageTitle>
    <LocalNotice />
    <div className="os-grid os-registry">
      {data.agents.map(agent => <article className="os-card os-stack os-agent" key={agent.id}>
        <div className="os-between">
          <div className="os-row"><Badge>{agent.kind}</Badge>{agent.disabled && <Badge>Disabled</Badge>}</div>
          {agent.kind === 'Custom' && <RemoveItem collection="agents" item={agent} />}
        </div>
        <Link to={agentLink(agent.id)} className="os-stack">
          <h2><LuBot />{agent.name}</h2>
          <p>{agent.description}</p>
          <div className="os-row os-muted">
            {Object.entries(registries).map(([label, key], index) => {
              const Icon = [LuPlug, LuSparkles, LuWrench][index];
              return <span className="os-row" key={key}><Icon />{label} {data[key].filter(item => item.bindings.includes(agent.id)).length}</span>;
            })}
          </div>
        </Link>
      </article>)}
    </div>
    {!data.agents.length && <Empty>Agents are unavailable. Sign in or retry.</Empty>}
    {open && <CreateAgent close={() => setOpen(false)} />}
  </div>;
}

function Assignments({ agent, collection }) {
  const { data, save } = useWorkspace();
  const [query, setQuery] = useState('');
  const filtered = data[collection].filter(item => matches(query, item.name, item.description));
  return <div className="os-stack">
    <Search value={query} onChange={setQuery} placeholder={'Search ' + collection} />
    <div>
      {filtered.map(item => {
        const assigned = item.bindings.includes(agent.id);
        return <Setting key={item.id} title={item.name} description={item.description || item.transport}>
          {item.enabled === false && <Badge>Disabled</Badge>}
          <Switch label={'Assign ' + item.name} checked={assigned} onChange={enabled =>
            save(collection, { ...item, bindings: enabled ? [...item.bindings, agent.id] : item.bindings.filter(id => id !== agent.id) }, 'Updated ' + agent.name + ' assignments')} />
        </Setting>;
      })}
      {!filtered.length && <Empty>No matching {collection}.</Empty>}
    </div>
  </div>;
}

function AgentEditor({ agent }) {
  const { data, preview, save } = useWorkspace();
  const [tab, setTab] = useState(sections[0]);
  const [draft, setDraft] = useState(agent);
  const [error, setError] = useState('');
  const patch = fields => setDraft({ ...draft, ...fields });
  const collection = registries[tab];
  function submit(event) {
    event.preventDefault();
    if (!draft.name.trim() || data.agents.some(row => row.id !== agent.id && row.name.toLowerCase() === draft.name.trim().toLowerCase())) {
      setError('Enter a unique agent name.');
      return;
    }
    if (!(draft.turns >= 1 && draft.turns <= 100 && draft.timeout >= 1 && draft.timeout <= 900)) {
      setError('Check the turn limit and timeout under Config & Prompt.');
      return;
    }
    if (draft.trigger === 'Scheduled' && !draft.schedule) {
      setError('Choose a time under Triggers.');
      return;
    }
    save('agents', { ...draft, name: draft.name.trim() }, 'Saved agent settings');
    setError('');
  }
  return <div className="os-page">
    <PageTitle title={agent.name} description={agent.description}>
      <Link to="/system/agents" className="os-btn"><LuArrowLeft />Agent</Link>
      <Badge>{agent.kind}</Badge>
    </PageTitle>
    <LocalNotice />
    <Tabs options={sections} value={tab} onChange={setTab} label="Agent editor" />
    <Card title={tab}>
      {collection ? <Assignments key={collection} agent={agent} collection={collection} /> :
        <form onSubmit={submit}>
          {tab === sections[0] && <>
            <div className="os-two">
              <Field label="Name" value={draft.name} onChange={e => patch({ name: e.target.value })} required maxLength="64" readOnly={agent.kind === 'Built-in'} />
              <Field label="Default model">
                <Select label="Default model" value={draft.profile} onChange={profile => patch({ profile })}
                  options={[['default', 'Follow task / active profile'], ...data.profiles.map(item => [item.id, item.name])]} />
              </Field>
              <Field label="Maximum turns" type="number" min="1" max="100" required value={draft.turns} onChange={e => patch({ turns: e.target.value })} />
              <Field label="Timeout (seconds)" type="number" min="1" max="900" required value={draft.timeout} onChange={e => patch({ timeout: e.target.value })} />
            </div>
            <Field label="Description" value={draft.description} onChange={e => patch({ description: e.target.value })} maxLength="500" />
            <Field label="System prompt"><textarea rows={9} maxLength="32000" value={draft.prompt} onChange={e => patch({ prompt: e.target.value })} /></Field>
            <Setting title="Enabled"><Switch label="Enabled" checked={!draft.disabled} onChange={enabled => patch({ disabled: !enabled })} /></Setting>
          </>}
          {tab === sections[1] && <Field label="Wrap-up prompt" hint="Use this prompt to describe the final report and evidence required.">
            <textarea rows={10} maxLength="16000" value={draft.wrap || ''} onChange={e => patch({ wrap: e.target.value })} /></Field>}
          {tab === 'Triggers' && <>
            <Field label="Run condition"><Select label="Run condition" value={draft.trigger} options={triggers} onChange={trigger => patch({ trigger })} /></Field>
            {draft.trigger === 'Scheduled' && <Field label="Daily time (UTC)" required type="time" value={draft.schedule || ''} onChange={e => patch({ schedule: e.target.value })} />}
            <Field label="Instructions"><textarea rows={5} maxLength="4000" value={draft.instructions || ''} onChange={e => patch({ instructions: e.target.value })} /></Field>
            <p className="os-info">{preview ? 'This local configuration does not schedule jobs or start an agent.'
              : 'The worker starts this agent and saves its report under Workspace, in Agent reports. A triggered agent can only read.'}</p>
          </>}
          {error && <p role="alert" className="tone-error">{error}</p>}
          <div className="os-row os-actions">
            <Button onClick={() => { setDraft(agent); setError(''); }}>Reset</Button>
            <Button type="submit" primary icon={LuSave}>Save changes</Button>
          </div>
        </form>}
    </Card>
  </div>;
}

export function AgentDetail() {
  const [params] = useSearchParams();
  const { data } = useWorkspace();
  const agent = data.agents.find(item => item.id === params.get('id'));
  return agent ? <AgentEditor agent={agent} key={agent.id} /> :
    <Empty>Agent unavailable. <Link className="os-link" to="/system/agents">Back to agents</Link></Empty>;
}
