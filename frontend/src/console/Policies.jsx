import { useState } from 'react';
import { Link } from 'react-router';
import { LuPencil, LuPlus, LuShieldCheck, LuSlidersHorizontal } from 'react-icons/lu';
import { useWorkspace } from './workspace';
import { matches } from './catalog';
import { Badge, Button, Card, Field, FormActions, Modal, PageTitle, Search, Select, Setting, Switch, Table, Tabs } from './ui';
import { Bindings, RemoveItem } from './RegistryControls';

const actions = ['Remediation', 'Inventory', 'Compliance', 'Reporting', 'All actions'];
const targets = { 'Resource group': 'resourceGroup', 'Resource ID': 'id', 'Resource name': 'name', 'Subscription': 'account', 'Region': 'location' };

function RuleForm({ item, asset, close }) {
  const { save } = useWorkspace();
  const [enabled, setEnabled] = useState(item.enabled ?? true);
  const [target, setTarget] = useState(item.target || (asset ? 'Resource group' : 'Remediation'));
  const [policy, setPolicy] = useState(item.policy || (asset ? 'Block' : 'Require approval'));
  function submit(event) {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(event.currentTarget));
    save(asset ? 'exclusions' : 'policies', { ...item, ...fields, match: fields.match.trim(), target, policy, enabled }, 'Saved rule');
    close();
  }
  return <Modal title={item.id ? 'Edit rule' : 'Create rule'} close={close}>
    <form onSubmit={submit}>
      <Field label={asset ? 'Note' : 'Rule name'} name="name" required maxLength="120" pattern=".*\S.*" defaultValue={item.name} />
      <div className="os-two">
        <Field label={asset ? 'Type' : 'Action'}>
          <Select label={asset ? 'Type' : 'Action'} value={target} onChange={setTarget} options={asset ? Object.keys(targets) : actions} />
        </Field>
        {!asset && <Field label="Priority" type="number" name="priority" min="0" max="9999" required defaultValue={item.priority ?? 100} />}
      </div>
      <Field label="Match content" name="match" defaultValue={item.match || (asset ? '' : 'All resources')} maxLength="512" required pattern=".*\S.*"
        hint={asset ? 'Matches the exact value, ignoring case.' : 'Use All resources or enter part of a cloud resource ID.'} />
      {!asset && <Field label="Decision"><Select label="Decision" value={policy} onChange={setPolicy} options={['Require approval', 'Block', 'Allow', 'Model review']} /></Field>}
      <Setting title="Enabled"><Switch label="Enabled" checked={enabled} onChange={setEnabled} /></Setting>
      <FormActions close={close} />
    </form>
  </Modal>;
}

function covers(rule, asset) {
  const match = rule.match.trim().toLowerCase().replace(/\/$/, '');
  const value = String(asset[targets[rule.target]] || '').toLowerCase();
  if (rule.target === 'Resource ID') return value === match || value.startsWith(match + '/');
  return value === match || (rule.target === 'Subscription' && value.split(':')[1] === match);
}

function RulePreview({ close }) {
  const { data, preview } = useWorkspace();
  const [assetId, setAsset] = useState(data.assets[0]?.id || '');
  const [action, setAction] = useState('Remediation');
  const item = data.assets.find(row => row.id === assetId);
  // The connected server records no region, so it blocks every change while a region rule is on.
  const blocked = item && data.exclusions.find(row => row.enabled && (preview || row.target !== 'Region'
    ? covers(row, item) : action === 'Remediation'));
  const match = blocked || (item && [...data.policies].sort((a, b) => b.priority - a.priority).find(row =>
    row.enabled && [action, 'All actions'].includes(row.target) &&
    (row.match === 'All resources' || matches(row.match, item.id))));
  return <Modal title="Preview rules" close={close}>
    <Field label="Asset"><Select label="Asset" value={assetId} options={data.assets.map(asset => [asset.id, asset.name])} onChange={setAsset} /></Field>
    <Field label="Action"><Select label="Action" options={actions.slice(0, -1)} value={action} onChange={setAction} /></Field>
    <Card title={match ? match.name : 'No matching rule'} actions={match && <Badge>{match.policy}</Badge>}>
      <p>Asset blocks take precedence. The first matching action rule wins, starting with the highest priority.</p>
    </Card>
    <p>No action will run.</p>
  </Modal>;
}

function ToolScope({ close }) {
  const { data, settings } = useWorkspace();
  const [value, setValue] = useState(data.settings.scopeTools ?? data.tools.map(row => row.id));
  return <Modal title="Scoped tools" close={close} wide>
    <form onSubmit={event => {
      event.preventDefault();
      settings({ scopeTools: value }, 'Saved tool scope');
      close();
    }}>
      <Bindings items={data.tools} value={value} onChange={setValue} label="Tools these rules apply to" />
      <FormActions close={close} />
    </form>
  </Modal>;
}

function ModelReview() {
  const { data, settings } = useWorkspace();
  const [model, setModel] = useState(data.settings.reviewModel || 'default');
  const [enabled, setEnabled] = useState(!!data.settings.reviewEnabled);
  return <Card title="Model configuration">
    <form onSubmit={event => {
      event.preventDefault();
      settings({ reviewModel: model, reviewEnabled: enabled, reviewPrompt: new FormData(event.currentTarget).get('instructions') }, 'Saved model review settings');
    }}>
      <Setting title="Model review"><Switch label="Model review" checked={enabled} onChange={setEnabled} /></Setting>
      <Field label="Model profile">
        <Select label="Model profile" value={model} onChange={setModel} options={[['default', 'Active profile'], ...data.profiles.map(p => [p.id, p.name])]} />
      </Field>
      <Field label="Review instructions"><textarea name="instructions" rows={7} maxLength="8000" defaultValue={data.settings.reviewPrompt || 'Summarise the proposed change, its scope and supporting evidence for a human reviewer.'} /></Field>
      <div><Button primary type="submit">Save settings</Button></div>
    </form>
  </Card>;
}

export function Policies({ asset = false }) {
  const { data, preview, save } = useWorkspace();
  const [tab, setTab] = useState('Interception rules');
  const [query, setQuery] = useState('');
  const [edit, setEdit] = useState(null);
  const [modal, setModal] = useState('');
  const collection = asset ? 'exclusions' : 'policies';
  const title = asset ? 'Asset interception' : 'Interception rules';
  const rows = data[collection].filter(row => matches(query, row.name, row.match, row.target, row.policy));
  if (!asset) rows.sort((a, b) => b.priority - a.priority);
  const columns = asset ? [['Type', 'target'], ['Match content', 'match'], ['Note', 'name']] :
    [['Priority', 'priority'], ['Rule', 'name'], ['Action', 'target'], ['Match content', 'match'], ['Decision', row => <Badge>{row.policy}</Badge>]];
  return <div className="os-page">
    <PageTitle title={title} description={preview ? 'Review policy drafts locally. Changes here do not enforce rules on your cloud accounts.'
      : 'Checked when a change is requested, approved and applied. Every change still needs an approval.'}>
      {!asset && <Button icon={LuSlidersHorizontal} onClick={() => setModal('scope')}>Scoped tools</Button>}
      <Button icon={LuShieldCheck} disabled={!data.assets.length} onClick={() => setModal('preview')}>Preview rules</Button>
      <Button primary icon={LuPlus} onClick={() => setEdit({})}>Create rule</Button>
    </PageTitle>
    {!asset && <Tabs label="Interception views" value={tab} onChange={setTab} options={['Interception rules', 'Model configuration']} />}
    {tab === 'Model configuration' ? <ModelReview /> : <>
      <div className="os-between"><Search placeholder="Search rules" value={query} onChange={setQuery} />
        <Link className="os-link" to="/system/intercept/approvals">Approval records</Link></div>
      <Table label={title} rows={rows} columns={[...columns,
        ['Enabled', item => <Switch label={'Enable ' + item.name} checked={item.enabled} onChange={enabled => save(collection, { ...item, enabled }, 'Updated rule')} />],
        ['', item => <div className="os-row"><Button className="os-ghost" icon={LuPencil} aria-label={'Edit ' + item.name} onClick={() => setEdit(item)} />
          <RemoveItem collection={collection} item={item} /></div>],
      ]} empty={query ? 'No matching rules.' : <Button onClick={() => setEdit({})}>Create the first rule</Button>} />
    </>}
    {edit && <RuleForm asset={asset} item={edit} close={() => setEdit(null)} />}
    {modal === 'scope' && <ToolScope close={() => setModal('')} />}
    {modal === 'preview' && <RulePreview close={() => setModal('')} />}
  </div>;
}

export function AssetPolicies() {
  return <Policies asset />;
}
