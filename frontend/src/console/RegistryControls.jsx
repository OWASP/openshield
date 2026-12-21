import { useState } from 'react';
import { LuPlus, LuTrash2 } from 'react-icons/lu';
import { Badge, Button, Modal } from './ui';
import { useWorkspace } from './workspace';

export function AddCard({ children, onClick }) {
  return <button className="os-add" onClick={onClick}><LuPlus size={22} />{children}</button>;
}

export function RemoveItem({ collection, item, after, disabled }) {
  const { update } = useWorkspace();
  const [open, setOpen] = useState(false);
  function remove() {
    update(current => {
      const next = { ...current, [collection]: current[collection].filter(row => row.id !== item.id) };
      if (collection === 'agents') {
        for (const key of ['skills', 'tools', 'servers']) {
          next[key] = current[key].map(row => ({ ...row, bindings: row.bindings.filter(id => id !== item.id) }));
        }
      }
      if (collection === 'profiles') {
        next.agents = current.agents.map(agent => agent.profile === item.id ? { ...agent, profile: 'default' } : agent);
        if (current.settings.reviewModel === item.id) next.settings = { ...current.settings, reviewModel: 'default' };
      }
      if (collection === 'servers') {
        next.skills = current.skills.map(row => ({ ...row, servers: row.servers?.filter(id => id !== item.id) }));
      }
      return next;
    }, 'Removed ' + item.name);
    setOpen(false);
    after?.();
  }
  return <>
    <Button className="os-ghost" disabled={disabled} aria-label={'Delete ' + item.name} icon={LuTrash2} onClick={() => setOpen(true)} />
    {open && <Modal title={'Delete ' + item.name + '?'} close={() => setOpen(false)}>
      <p>This removes the entry from this workspace. Existing records stay in history.</p>
      <div className="os-row os-actions"><Button onClick={() => setOpen(false)}>Cancel</Button>
        <Button onClick={remove} primary>Delete</Button></div>
    </Modal>}
  </>;
}

export function Bindings({ items, value, onChange, label = 'Bind agents' }) {
  return <fieldset><legend>{label}</legend>
    {items.length ? <div className="os-two">{items.map(item =>
      <label className="os-check" key={item.id}>
        <input type="checkbox" checked={value.includes(item.id)} onChange={event =>
          onChange(event.target.checked ? [...value, item.id] : value.filter(id => id !== item.id))} />
        {item.name}
      </label>)}</div> : <p>No entries available.</p>}
  </fieldset>;
}

export function AgentTags({ item }) {
  const { data } = useWorkspace();
  const agents = data.agents.filter(agent => item.bindings.includes(agent.id));
  return <div className="os-row">
    {agents.map(agent => <Badge key={agent.id}>{agent.name}</Badge>)}
    {!agents.length && <small>No agents assigned</small>}
  </div>;
}
