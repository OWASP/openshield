import { useState } from 'react';
import { Link, useSearchParams } from 'react-router';
import {
  LuBoxes, LuBuilding2, LuCloud, LuDatabase, LuDownload, LuFolder, LuHardDrive,
  LuKeyRound, LuNetwork, LuPlus, LuServer, LuShield, LuUpload,
} from 'react-icons/lu';
import { useWorkspace } from './workspace';
import { download, exportRows, findingLink, formatDate, groupBy, matches, taskLink } from './catalog';
import { NewTask } from './Tasks';
import { errorText } from './live';
import { api } from '../utils/api';
import { Badge, Button, Card, Copy, Empty, Facts, Field, FormActions, Modal, PageTitle, Refresh, Search, Table, Tabs } from './ui';

const inventoryTabs = [
  ['Accounts', 'Accounts', LuBuilding2], ['All', 'All resources', LuBoxes], ['Storage', 'Storage', LuHardDrive],
  ['Identity', 'Identity', LuKeyRound], ['Compute', 'Compute', LuServer], ['Database', 'Databases', LuDatabase],
  ['Network', 'Network', LuNetwork], ['KeyVault', 'Key vaults', LuShield],
];

function AddAccount({ close }) {
  const { data, preview, save } = useWorkspace();
  const [error, setError] = useState('');
  function submit(event) {
    event.preventDefault();
    const fields = Object.fromEntries(new FormData(event.currentTarget));
    const id = fields.id.trim();
    const name = fields.name.trim();
    if (!name || !id) return setError('Enter a name and account ID.');
    if (data.accounts.some(a => a.id === id || a.name.toLowerCase() === name.toLowerCase())) {
      setError('An account with that name or ID already exists.');
      return;
    }
    save('accounts', { ...fields, id, name }, 'Sample account added');
    close();
  }
  return <Modal title="Add cloud account" close={close}>
    {preview ? <form onSubmit={submit}>
      <Field label="Cloud provider"><select name="provider"><option>Azure</option><option>AWS</option><option>Contabo</option><option>GCP</option></select></Field>
      <Field label="Account name" name="name" placeholder="Production" required maxLength="75" />
      <Field label="Subscription or account ID" name="id" placeholder="sample-prod" required maxLength="128" />
      <Field label="Asset scope" hint="One resource group or tag per line."><textarea name="scope" /></Field>
      <p>Use sample identifiers. This form creates a preview entry in this tab.</p>
      {error && <p role="alert">{error}</p>}
      <FormActions close={close} />
    </form> : <>
      <p>An administrator authorizes Azure, AWS, Google Cloud and pinned Contabo accounts on the server.
        Import-only accounts appear once authorized or after their collector reports results.</p>
      <Link className="os-btn os-primary" to="/function/tasks">Open tasks</Link>
    </>}
  </Modal>;
}

function resourceMatches(asset, query) {
  const fields = {
    type: asset.type || asset.category, category: asset.category, group: asset.resourceGroup,
    account: asset.account, risk: asset.risk, name: asset.name, location: asset.location,
  };
  return query.split(/\s+and\s+/i).every(term => {
    const filter = term.match(/^([a-z]+)\s*=\s*(.+)$/i);
    if (!filter) return matches(term, asset.id, ...Object.values(fields));
    const key = filter[1].toLowerCase();
    return Object.hasOwn(fields, key) && matches(filter[2], fields[key]);
  });
}

export function Assets() {
  const { data, preview, scope, setScope } = useWorkspace();
  const [params, setParams] = useSearchParams();
  const query = params.get('q') || '';
  const [tab, setTab] = useState(query ? 'All' : 'Accounts');
  const [mode, setMode] = useState('Table');
  const [detail, setDetail] = useState(null);
  const [adding, setAdding] = useState(false);
  const accounts = data.accounts.filter(a => !scope || a.id === scope);
  const shown = data.assets.filter(a => (tab === 'All' || tab === a.category) && resourceMatches(a, query));
  const byAccount = groupBy(shown, 'account');
  const linked = detail ? data.findings.filter(f => f.resourceId === detail.id) : [];
  function changeTab(value) {
    setTab(value);
    setParams({});
  }
  return <div className="os-stack">
    <PageTitle title="Assets" description={preview ? '' : 'Resources with findings in the latest completed scan of each environment'}>
      <span className="os-muted">{data.assets.length} assets in total</span>
      <Refresh /><Button primary icon={LuPlus} onClick={() => setAdding(true)}>Add cloud account</Button>
    </PageTitle>
    <Tabs value={tab} onChange={changeTab} label="Resource type" options={inventoryTabs.map(([id, title, Icon]) =>
      [id, id === 'Accounts' ? title + ' ' + accounts.length : title, Icon])} />
    {tab === 'Accounts' ? <div className="os-inventory os-table">
      <Table label="Cloud accounts" paginate={false} rows={accounts} empty="No accounts in scope." columns={[
        ['Account', a => <button className="os-row os-link" onClick={() => { setScope(a.id); changeTab('All'); }}><LuCloud />{a.name}</button>],
        ['Provider', 'provider'], ['Assets', a => data.assets.filter(r => r.account === a.id).length],
        preview ? ['Asset scope', a => a.scope || a.id] : ['Latest assessment', a => <Badge>{a.status}</Badge>],
        ['Actions', a => <Button onClick={() => { setScope(a.id); changeTab('All'); setMode('Tree'); }}>View resources</Button>],
      ]} />
      {scope && <Button className="os-ghost" onClick={() => setScope('')}>Show all accounts</Button>}
    </div> : <>
      <div className="os-row">
        <Search value={query} onChange={q => setParams(q ? { q } : {}, { replace: true })} className="os-grow"
          placeholder="Search resources or filter by category=Storage AND risk=High" />
        <Tabs label="Inventory display" options={['Table', 'Tree']} value={mode} onChange={setMode} />
        <Button icon={LuDownload} disabled={!shown.length} onClick={() => exportRows(shown.map(({ id, name, category, account, resourceGroup, risk }) =>
          ({ id, name, category, account, resourceGroup, risk })), 'resources', 'CSV')}>Export</Button>
      </div>
      {mode === 'Table' ? <Table label="Cloud assets" rows={shown} columns={[
        ['Resource', a => <button className="os-link" onClick={() => setDetail(a)}>{a.name || a.id}</button>],
        ['Type', a => a.type || a.category], ['Resource group', 'resourceGroup'], ['Account', 'account'],
        ['Location', a => a.location || 'Unknown'], ['Risk', a => <Badge>{a.risk}</Badge>],
      ]} /> : <Card className="os-inventory">
        {!shown.length && <Empty>No matching resources.</Empty>}
        {byAccount.map(([account, assets]) => <details key={account} open>
          <summary>{accounts.find(a => a.id === account)?.name || account} · {assets.length} resources</summary>
          <div className="os-tree">
            {groupBy(assets, 'resourceGroup').map(([group, rows]) => <details open key={group}>
              <summary>{group} · {rows.length}</summary>
              <div className="os-tree">{rows.map(asset => <button className="os-resource" key={asset.id} onClick={() => setDetail(asset)}>
                <LuBoxes /><span className="os-truncate">{asset.name}</span><span className="os-end"><Badge>{asset.risk}</Badge></span>
              </button>)}</div>
            </details>)}
          </div>
        </details>)}
      </Card>}
    </>}
    {adding && <AddAccount close={() => setAdding(false)} />}
    {detail && <Modal title={detail.name} close={() => setDetail(null)} drawer>
      <Facts items={[['Resource group', detail.resourceGroup], ['Account', detail.account], ['Risk', detail.risk], ['Type', detail.type || detail.category]]} />
      <pre>{detail.id}</pre>
      <h3>Linked findings</h3>
      {linked.map(f => <Link key={f.id} className="os-link" to={findingLink(f.id)}>{f.ruleName}</Link>)}
      {!linked.length && <Empty>No linked findings in this snapshot.</Empty>}
    </Modal>}
  </div>;
}

export function AssetSync() {
  const { preview, data, save, lastUpdate, status, known } = useWorkspace();
  const [scanning, setScanning] = useState(false);
  const [tab, setTab] = useState('Azure');
  const [adding, setAdding] = useState(false);
  const accounts = data.accounts.filter(a => a.provider === tab);
  const native = accounts.find(account => account.capabilities?.includes('scan'));
  const scannable = native || ['Azure', 'AWS', 'GCP'].includes(tab);
  const clouds = [...new Set(['Azure', 'Contabo', 'AWS', 'GCP', ...data.accounts.map(a => a.provider)])];
  return <div className="os-page">
    <PageTitle title="Asset sync" description="Refresh cloud inventory from your assessment records" />
    <Tabs label="Data source" value={tab} options={clouds} onChange={setTab} />
    <Card title="Data source status" actions={<Refresh />} className="os-stack">
      <Facts items={[['Provider', tab], ['Accounts', accounts.length],
        ['Source', preview ? 'Sample data' : status],
        ['Last refresh', lastUpdate ? formatDate(lastUpdate) : 'No refresh yet']]} />
      {preview && <Button icon={LuPlus} onClick={() => setAdding(true)}>Add sample account</Button>}
      {!preview && <p>{scannable ? tab + ' inventory comes from completed scans. Request a scan to collect new results.'
        : tab === 'Contabo' ? 'To enable native scans, authorize and pin one Contabo customer. Other customers can import complete collections.'
          : tab + ' results are sent by an external collector. This server cannot start a collection.'}</p>}
      {!preview && scannable && <Button icon={LuPlus} primary onClick={() => setScanning(true)}>Request scan</Button>}
    </Card>
    <Table label="Sync sources" rows={accounts} empty={preview || known('accounts') ? 'No matching records.' : 'Accounts are unavailable. Sign in or retry.'} columns={[
      ['Account', 'name'], ['ID', 'id'], ['Last sync', a => a.synced ? formatDate(a.synced) : 'No sync recorded'],
      preview ? ['Actions', a => <Button onClick={() => save('accounts', { ...a, synced: new Date().toISOString() }, 'Sample sync recorded')}>Simulate sync</Button>]
        : ['Latest run', a => <>{a.scanId ? <Link to={taskLink(a.scanId)}>{a.status}</Link> : a.status}{a.error && <p>{a.error}</p>}</>],
    ]} />
    {scanning && <NewTask initialAccount={native?.id} close={() => setScanning(false)} />}
    {adding && <AddAccount close={() => setAdding(false)} />}
  </div>;
}

export function Workspace() {
  const { data, preview, save, update, notify } = useWorkspace();
  const [path, setPath] = useState('');
  const [open, setOpen] = useState(null);
  const [folder, setFolder] = useState(false);
  const [error, setError] = useState('');
  const rows = data.files.filter(file => file.folder === path);
  // The server lists files without their text.
  async function read(file, then) {
    try { then({ ...file, text: file.text ?? await api.getConsoleFile(file.id) }); }
    catch (failure) { notify('Could not open ' + file.name + '. ' + errorText(failure)); }
  }
  function add(name, text, directory) {
    if (!name.trim() || /[\\/]/.test(name) || ['.', '..'].includes(name.trim())) return setError('Use a single file or folder name.');
    if (rows.some(row => row.name === name.trim())) return setError('That name already exists here.');
    save('files', { name: name.trim(), text, directory, folder: path, time: new Date().toISOString() }, preview ? 'Added to this tab' : 'Added ' + name.trim());
    setError('');
    setFolder(false);
  }
  async function loadFile(event) {
    const file = event.target.files[0];
    event.target.value = '';
    if (!file) return;
    if (file.size > 1024 * 1024 || !/\.(txt|md|csv|json)$/i.test(file.name)) {
      return notify('Choose a text, Markdown, CSV or JSON file of 1 MB or less.');
    }
    try { add(file.name, await file.text(), false); }
    catch { setError('Could not read that file.'); }
  }
  return <div className="os-stack">
    <PageTitle title="Workspace" description={preview ? 'Local files stay in memory until you reload this tab.'
      : 'Files on this server, readable by everyone who signs in.'}>
      <Button icon={LuFolder} onClick={() => { setError(''); setFolder(true); }}>New folder</Button>
      <label className="os-btn"><LuUpload />Upload<input className="sr-only" type="file" accept=".txt,.md,.json,.csv" onChange={loadFile} /></label>
    </PageTitle>
    <div className="os-row">
      <button className="os-link" onClick={() => setPath('')}>Workspace</button>
      {path && path.split('/').map((item, index, parts) => <button className="os-link" key={index}
        onClick={() => setPath(parts.slice(0, index + 1).join('/'))}>/ {item}</button>)}
    </div>
    {!folder && error && <p role="alert">{error}</p>}
    <Table rows={rows} label="Files" columns={[
      ['Name', file => <button className="os-row os-link" onClick={() => file.directory ? setPath([path, file.name].filter(Boolean).join('/')) : read(file, setOpen)}>
        {file.directory && <LuFolder />}{file.name}</button>],
      ['Size', file => file.directory ? 'Folder' : (file.size ?? new Blob([file.text]).size) + ' B'],
      ['Modified', file => formatDate(file.time)],
      ['Actions', file => file.directory ? null : <Button icon={LuDownload} onClick={() => read(file, full => download(full.name, full.text))}>Download</Button>],
    ]} />
    {folder && <Modal title="New folder" close={() => setFolder(false)}>
      <form onSubmit={e => { e.preventDefault(); add(new FormData(e.currentTarget).get('name'), '', true); }}>
        <Field name="name" label="Folder name" required maxLength={100} />
        {error && <p role="alert">{error}</p>}
        <FormActions close={() => setFolder(false)} submit="Create" />
      </form>
    </Modal>}
    {open && <Modal title={open.name} wide close={() => setOpen(null)}>
      <pre>{open.text}</pre><div className="os-row"><Copy text={open.text} />
        <Button onClick={() => {
          update(current => ({ ...current, files: current.files.filter(f => f.id !== open.id) }), preview ? 'Removed local copy' : 'Removed ' + open.name);
          setOpen(null);
        }}>{preview ? 'Remove local copy' : 'Remove file'}</Button></div>
    </Modal>}
  </div>;
}

export function CLI() {
  const [platform, setPlatform] = useState('Windows');
  const python = platform === 'Windows' ? 'py' : 'python3';
  const steps = [
    ['Install OpenShield', python + ' -m pip install owasp-openshield'],
    ['Check the installed version', 'openshield --version'],
    ['Inspect scan options', 'openshield scan --help'],
    ['Check local reporting support', 'openshield report --help'],
    ['Check offline collection export', 'openshield export --help'],
  ];
  return <div className="os-page">
    <PageTitle title="CLI" description="Use OpenShield in your own terminal.">
      <Tabs label="Platform" options={['Windows', 'macOS / Linux']} value={platform} onChange={setPlatform} />
    </PageTitle>
    <Card title="Quick start" className="os-stack">
      {steps.map(([label, command]) => <div key={label} className="os-stack"><h3>{label}</h3>
        <div className="os-code"><code>{command}</code><Copy text={command} /></div></div>)}
    </Card>
    <Card title="Cloud access"><p>Use authorized read-only credentials for each target. Select azure, aws, contabo or gcp with
      <code> --provider</code> and specify the subscription, account, customer or project ID. Save JSON locally for an approved-scope report.
      Check the commands supported by your installed release before scanning.</p></Card>
  </div>;
}
