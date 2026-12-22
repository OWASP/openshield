import { useState } from 'react';
import { LuBell, LuRefreshCw, LuSend, LuSettings2 } from 'react-icons/lu';
import { api } from '../utils/api';
import { errorText } from './live';
import { useWorkspace } from './workspace';
import { formatDate, unique } from './catalog';
import { Badge, Button, Card, Field, FormActions, Modal, PageTitle, Select, Setting, Switch, Table, Tabs } from './ui';
import { AddCard, RemoveItem } from './RegistryControls';

function ChannelForm({ item, close }) {
  const { save } = useWorkspace();
  const [type, setType] = useState(item.type || 'DingTalk');
  const [mode, setMode] = useState(item.mode || 'Realtime');
  const [severity, setSeverity] = useState(item.severity || 'All');
  const [enabled, setEnabled] = useState(item.enabled ?? true);
  const [changes, setChanges] = useState(item.changes ?? false);
  return <Modal drawer close={close} title={item.id ? 'Edit notification channel' : 'Add notification channel'}>
    <form onSubmit={event => {
      event.preventDefault();
      const fields = Object.fromEntries(new FormData(event.currentTarget));
      save('channels', { ...item, ...fields, type, mode, severity, changes, enabled }, 'Saved notification channel');
      close();
    }}>
      <Field label="Channel type"><Select label="Channel type" value={type} options={['DingTalk', 'Slack', 'Teams', 'Telegram', 'Webhook']} onChange={setType} /></Field>
      <Field label="Channel name" name="name" required maxLength="80" pattern=".*\S.*" defaultValue={item.name} />
      <Field label="Webhook" placeholder="Configure on the server" disabled />
      <Field label="Signing secret" placeholder="Managed by your server" type="password" autoComplete="off" disabled />
      <div className="os-two">
        <Field label="Delivery"><Select label="Delivery" value={mode} options={['Realtime', 'Digest']} onChange={setMode} /></Field>
        <Field label="Rate limit per minute" type="number" name="rate" min="1" max="1000" defaultValue={item.rate || 20} required />
      </div>
      <Field label="Minimum severity"><Select label="Minimum severity" value={severity} onChange={setSeverity} options={['All', 'Info', 'Low', 'Medium', 'High', 'Critical']} /></Field>
      <div className="os-two">
        <Field label="Include types" name="include" placeholder="Storage, Network" defaultValue={item.include} maxLength="500" />
        <Field label="Exclude types" name="exclude" placeholder="Identity" defaultValue={item.exclude} maxLength="500" />
        <Field label="Task IDs" name="tasks" placeholder="All tasks" defaultValue={item.tasks} maxLength="500" />
        <Field label="Asset IDs" name="assets" placeholder="All assets" defaultValue={item.assets} maxLength="500" />
      </div>
      <small>Separate values with commas. Exclusions take precedence.</small>
      <Setting title="Include status changes"><Switch label="Include status changes" checked={changes} onChange={setChanges} /></Setting>
      <Setting title="Enabled"><Switch label="Enabled" checked={enabled} onChange={setEnabled} /></Setting>
      <FormActions close={close} />
    </form>
  </Modal>;
}

function DeliveryLog() {
  const { data, preview, notify, refresh } = useWorkspace();
  const [channel, setChannel] = useState('');
  const [status, setStatus] = useState('');
  const rows = data.deliveries.filter(row => (!channel || channel === row.channel) && (!status || status === row.status));
  return <div className="os-stack">
    <div className="os-row">
      <Select all="All channels" label="Channel" options={unique([...data.deliveries, ...data.channels.map(item => ({ channel: item.name }))], 'channel')} value={channel} onChange={setChannel} />
      <Select all="All statuses" label="Delivery status" options={[...(preview ? ['Preview'] : []), 'Sent', 'Pending', 'Failed']} value={status} onChange={setStatus} />
      <Button icon={LuRefreshCw} onClick={() => preview ? notify('Local log · ' + rows.length + ' records') : refresh()}>Refresh</Button>
    </div>
    <Table label="Delivery log" rows={rows} empty="No deliveries." columns={[
      ['Time', row => formatDate(row.time)], ['Finding', 'title'], ['Channel', 'channel'], ['Status', row => <Badge>{row.status}</Badge>],
      ['Attempts', 'attempts'], ['Error', 'error'],
    ]} />
  </div>;
}

export function Notifications() {
  const { data, preview, save, settings, notify, refresh } = useWorkspace();
  const [tab, setTab] = useState('Channels');
  const [edit, setEdit] = useState(null);
  const config = data.settings;
  const stats = [
    ['Channels', data.channels.length], ['Enabled', data.channels.filter(item => item.enabled).length],
    ...['Sent', 'Pending', 'Failed'].map(status => [status, data.deliveries.filter(item => item.status === status).length]),
  ];
  async function sendTest(item) {
    try {
      await api.testConsoleChannel(item.id);
      notify('Test message queued. The worker sends it within a few seconds.');
      setTab('Delivery log');
      refresh();
    } catch (failure) {
      notify('Not sent. ' + errorText(failure));
    }
  }
  function previewDelivery(item) {
    if (!preview) return sendTest(item);
    save('deliveries', {
      time: new Date().toISOString(), title: 'Channel test', status: 'Preview', channel: item.name,
      attempts: 0, error: 'None',
    }, 'Created a test record. Nothing was sent.');
    setTab('Delivery log');
  }
  return <div className="os-page">
    <PageTitle title="Notifications" description={preview ? 'Local configuration only. Test deliveries stay in this workspace.'
      : 'The worker sends new findings and review updates to these channels.'}>
      <span>Push master switch</span><Switch label="Push master switch" checked={config.notifications} onChange={notifications => settings({ notifications }, 'Updated notification preference')} />
    </PageTitle>
    <div className="os-metrics">{stats.map(([key, count]) => <div className="os-card" key={key}><p>{key}</p><strong className="os-stat">{count}</strong></div>)}</div>
    <Card title="Global settings" icon={LuSettings2}>
      <form onSubmit={event => {
        event.preventDefault();
        const values = Object.fromEntries(new FormData(event.currentTarget));
        settings(values, 'Saved global settings');
      }}>
        <div className="os-two">
          <Field label="Link-back URL" name="baseUrl" type="url" pattern="https?://[^@?#]+" defaultValue={config.baseUrl || window.location.origin} maxLength="300" hint="Use a public console URL without credentials or query parameters." />
          <Field label="Digest interval (minutes)" name="digest" defaultValue={config.digest} type="number" min="1" max="1440" required />
          <Field label="Summary length (characters)" name="summaryLength" defaultValue={config.summaryLength} type="number" min="20" max="4000" required />
          <Field label="Assets listed per finding" name="assetLimit" defaultValue={config.assetLimit} type="number" min="1" max="100" required />
        </div>
        <div><Button primary type="submit">Save global settings</Button></div>
      </form>
    </Card>
    <Tabs label="Notification views" value={tab} onChange={setTab} options={['Channels', 'Delivery log']} />
    {tab === 'Channels' ? <div className="os-grid os-registry">
      <AddCard onClick={() => setEdit({})}>Add channel</AddCard>
      {data.channels.map(item => <Card title={item.name} icon={LuBell} key={item.id}
        actions={<Switch label={'Enable ' + item.name} checked={item.enabled} onChange={enabled => save('channels', { ...item, enabled }, 'Updated channel')} />}>
        <div className="os-stack">
          <div className="os-row"><Badge>{item.type}</Badge><Badge>{item.mode}</Badge><Badge>{item.rate}/min</Badge>
            {!preview && !data.connected.channels?.includes(item.id) && <Badge>Not connected on server</Badge>}</div>
          <div className="os-between">
            <Button onClick={() => setEdit(item)}>Edit</Button>
            <Button onClick={() => previewDelivery(item)} disabled={!item.enabled || !config.notifications}>{preview ? 'Preview delivery' : 'Send test'}</Button>
            <RemoveItem item={item} collection="channels" />
          </div>
        </div>
      </Card>)}
    </div> : <DeliveryLog />}
    {edit && <ChannelForm item={edit} close={() => setEdit(null)} />}
  </div>;
}

export function ChatBot() {
  const { data, preview, settings, notify } = useWorkspace();
  const bot = data.settings.bot || {};
  const [enabled, setEnabled] = useState(!!bot.enabled);
  const connected = !preview && data.connected.telegram;
  const [testing, setTesting] = useState(false);
  async function test() {
    setTesting(true);
    try {
      notify('Connected to Telegram as @' + await api.testConsoleBot());
    } catch (failure) {
      notify(errorText(failure));
    }
    setTesting(false);
  }
  return <div className="os-page">
    <PageTitle title="Chat bot" description={preview ? 'Draft Telegram routing preferences for your OpenShield workspace.'
      : 'Ask the Main agent about your cloud posture from Telegram.'} />
    <Card title="Status" actions={<Badge>{!bot.enabled ? 'Off' : preview ? 'Draft' : connected ? 'Active' : 'Token needed'}</Badge>}>
      <p>{preview ? 'Telegram is disconnected. This console does not store tokens or send chat messages.'
        : connected ? 'The server has a Telegram token. The bot answers only the chats and users allowed below, and it can only read.'
          : 'Add a Telegram token to the server configuration to connect the bot. This console never stores it.'}</p>
    </Card>
    <Card title="Telegram" icon={LuSend}>
      <form onSubmit={event => {
        event.preventDefault();
        settings({ bot: { ...Object.fromEntries(new FormData(event.currentTarget)), enabled } }, preview ? 'Saved chat bot draft' : 'Saved chat bot settings');
      }}>
        <Setting title="Enabled"><Switch label="Enabled" checked={enabled} onChange={setEnabled} /></Setting>
        <Field label="Bot token" type="password" autoComplete="off" disabled placeholder="Configure on the server" />
        <div className="os-two">
          <Field label="Allowed chat IDs" name="chats" defaultValue={bot.chats} placeholder="Comma-separated IDs" required={enabled} maxLength="500" />
          <Field label="Allowed user IDs" name="users" defaultValue={bot.users} placeholder="Comma-separated IDs" maxLength="500" />
        </div>
        <Field label="API URL (optional)" name="endpoint" defaultValue={preview ? bot.endpoint : undefined} type="url" pattern="https://[^@?#]+"
          placeholder={preview ? 'https://api.telegram.org' : 'Configure on the server'} disabled={!preview} maxLength="200" />
        <div className="os-row"><Button primary type="submit">Save</Button><Button disabled={!connected || testing} onClick={test}>Test connection</Button></div>
      </form>
    </Card>
  </div>;
}
