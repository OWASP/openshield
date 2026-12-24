import { useState } from 'react';
import { LuArrowDown, LuArrowUp, LuBrain, LuPencil, LuPlus, LuSettings2, LuStar } from 'react-icons/lu';
import { useWorkspace } from './workspace';
import { Badge, Button, Card, Field, FormActions, LocalNotice, Modal, PageTitle, Select, Setting, Switch, Tabs } from './ui';
import { AddCard, RemoveItem } from './RegistryControls';

function ProfileForm({ item, close }) {
  const { data, preview, save } = useWorkspace();
  const [provider, setProvider] = useState(item.provider || 'Azure OpenAI');
  const [error, setError] = useState('');
  function submit(event) {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(event.currentTarget));
    if (data.profiles.some(row => row.id !== item.id && row.name.toLowerCase() === fields.name.trim().toLowerCase())) {
      setError('Use a unique profile name.');
      return;
    }
    save('profiles', { ...item, ...fields, provider, name: fields.name.trim(), active: !data.profiles.length || !!item.active }, 'Saved model profile');
    close();
  }
  return <Modal drawer close={close} title={item.id ? 'Edit model profile' : 'Create model profile'}>
    <form onSubmit={submit}>
      <Field label="Name" name="name" defaultValue={item.name} required pattern=".*\S.*" maxLength={64} />
      <Field label="Provider"><Select label="Provider" options={['Azure OpenAI', 'OpenAI', 'Anthropic', 'Ollama', 'OpenAI compatible']} value={provider} onChange={setProvider} /></Field>
      <Field label="Model" name="model" defaultValue={item.model} required maxLength={100} pattern=".*\S.*" />
      <div className="os-two">
        <Field label="Requests per minute" name="limit" type="number" min="1" max="100000" required defaultValue={item.limit || 60} />
        <Field label="Context window" name="context" type="number" min="1000" max="2000000" required defaultValue={item.context || 128000} />
        <Field label="Max output tokens" name="output" type="number" min="1" max="2000000" defaultValue={item.output || 4096} />
        <Field label="Temperature" name="temperature" type="number" min="0" max="2" step="0.1" defaultValue={item.temperature ?? 0.3} />
      </div>
      <p className="os-info">{preview ? 'Profiles are local drafts. Configure connections and credentials on the OpenShield server.'
        : 'Set the key and address for this provider on the OpenShield server. They are never stored here.'}</p>
      {error && <p role="alert" className="tone-error">{error}</p>}
      <FormActions close={close} />
    </form>
  </Modal>;
}

function Pool({ close }) {
  const { data, update } = useWorkspace();
  const [order, setOrder] = useState(data.profiles);
  const [enabled, setEnabled] = useState(data.settings.pool);
  const [fallback, setFallback] = useState(data.settings.fallback);
  const [strategy, setStrategy] = useState(data.settings.strategy);
  function move(index, step) {
    const items = order.slice();
    const [item] = items.splice(index, 1);
    items.splice(index + step, 0, item);
    setOrder(items);
  }
  return <Modal drawer title="LLM Pool · Failover" close={close}>
    <form onSubmit={event => {
      event.preventDefault();
      update(current => ({ ...current, profiles: order, settings: { ...current.settings, pool: enabled, fallback, strategy } }), 'Saved pool settings');
      close();
    }}>
      <Setting title="Enable pool"><Switch label="Enable pool" checked={enabled} onChange={setEnabled} /></Setting>
      <Setting title="Fall back when a pinned profile fails"><Switch label="Allow fallback" checked={fallback} onChange={setFallback} disabled={!enabled} /></Setting>
      <Field label="Strategy"><Select label="Strategy" options={['Primary first', 'Round robin']} value={strategy} onChange={setStrategy} /></Field>
      <h3>Pool order</h3>
      {order.map((profile, index) => <div className="os-between" key={profile.id}>
        <label className="os-check"><input type="checkbox" checked={!profile.excluded}
          onChange={() => setOrder(order.map(row => row === profile ? { ...row, excluded: !row.excluded } : row))} />
          {profile.name}</label>
        <div className="os-row">
          <Button icon={LuArrowUp} disabled={!index} aria-label={'Move ' + profile.name + ' up'} onClick={() => move(index, -1)} />
          <Button icon={LuArrowDown} disabled={index === order.length - 1} aria-label={'Move ' + profile.name + ' down'} onClick={() => move(index, 1)} />
        </div>
      </div>)}
      {enabled && !order.some(item => !item.excluded) && <p>Select a profile before enabling the pool.</p>}
      <FormActions close={close} disabled={enabled && !order.some(item => !item.excluded)} />
    </form>
  </Modal>;
}

export function Models() {
  const { data, preview, settings, update } = useWorkspace();
  const [tab, setTab] = useState('Model profiles');
  const [edit, setEdit] = useState(null);
  const [pool, setPool] = useState(false);
  function activate(item) {
    update(current => ({ ...current, profiles: current.profiles.map(row => ({ ...row, active: row.id === item.id })) }), 'Active profile set to ' + item.name);
  }
  return <div className="os-page">
    <PageTitle title="LLM">
      <Button icon={LuSettings2} onClick={() => setPool(true)}>Pool settings</Button>
      <Button primary icon={LuPlus} onClick={() => setEdit({})}>Create profile</Button>
    </PageTitle>
    <LocalNotice />
    <Tabs label="LLM settings" options={['Model profiles', 'Retry & backoff']} value={tab} onChange={setTab} />
    {tab === 'Model profiles' ? <div className="os-grid os-registry">
      {data.profiles.map(item => <Card key={item.id} title={item.name} icon={LuBrain} actions={
        <Button icon={LuStar} className="os-ghost" aria-label={'Use ' + item.name} aria-pressed={item.active} onClick={() => activate(item)} />
      }>
        <div className="os-stack">
          <div className="os-row"><Badge>{item.provider}</Badge>{item.active && <Badge tone="success">Active</Badge>}{item.excluded && <Badge>Excluded from pool</Badge>}
            {!preview && !data.connected.profiles?.includes(item.id) && <Badge>No credentials on server</Badge>}</div>
          <code>{item.model}</code>
          <div className="os-between"><small>{item.limit} requests / min</small><div className="os-row">
            <Button icon={LuPencil} aria-label={'Edit ' + item.name} onClick={() => setEdit(item)} />
            <RemoveItem collection="profiles" item={item} disabled={item.active && data.profiles.length > 1} />
          </div></div>
        </div>
      </Card>)}
      <AddCard onClick={() => setEdit({})}>Create profile</AddCard>
    </div> : <Card title="Retry & backoff">
      <form onSubmit={event => {
        event.preventDefault();
        const values = new FormData(event.currentTarget);
        settings({ retries: Number(values.get('retries')), backoff: Number(values.get('backoff')), timeout: Number(values.get('timeout')) }, 'Saved retry settings');
      }}>
        <div className="os-three">
          <Field name="retries" type="number" label="Maximum retries" min="0" max="10" defaultValue={data.settings.retries} required />
          <Field name="backoff" type="number" label="Initial delay (seconds)" min="1" max="120" defaultValue={data.settings.backoff} required />
          <Field name="timeout" type="number" label="Request timeout (seconds)" min="1" max="900" defaultValue={data.settings.timeout} required />
        </div>
        <div><Button primary type="submit">Save settings</Button></div>
      </form>
    </Card>}
    {pool && <Pool close={() => setPool(false)} />}
    {edit && <ProfileForm item={edit} close={() => setEdit(null)} />}
  </div>;
}
