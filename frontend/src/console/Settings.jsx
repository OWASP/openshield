import { useState } from 'react';
import { LuActivity, LuBot, LuMessageSquare, LuNetwork, LuSettings2, LuShieldCheck } from 'react-icons/lu';
import { useWorkspace } from './workspace';
import { Button, Card, Field, LocalNotice, PageTitle, Select, Setting, Switch } from './ui';

function Preference({ name, title, description, fallback = false }) {
  const { data, settings } = useWorkspace();
  return <Setting title={title} description={description}>
    <Switch label={title} checked={data.settings[name] ?? fallback} onChange={value => settings({ [name]: value }, 'Updated ' + title.toLowerCase())} />
  </Setting>;
}

function PreferenceList({ name, title, description, options, numeric, fallback }) {
  const { data, settings } = useWorkspace();
  return <Setting title={title} description={description}>
    <Select label={title} value={data.settings[name] ?? fallback} options={options}
      onChange={value => settings({ [name]: numeric ? Number(value) : value }, 'Updated ' + title.toLowerCase())} />
  </Setting>;
}

function WorkerSettings() {
  const { data, settings } = useWorkspace();
  const [count, setCount] = useState(data.settings.concurrency);
  return <Card title="Work concurrency" icon={LuBot}>
    <form onSubmit={event => {
      event.preventDefault();
      const values = Object.fromEntries(new FormData(event.currentTarget));
      settings({ concurrency: count, context: Number(values.context), reserve: Number(values.reserve) }, 'Saved worker preferences');
    }}>
      <Field label={'Worker agent count · ' + count} type="range" min="1" max="12" value={count} onChange={e => setCount(Number(e.target.value))} />
      <div className="os-two">
        <Field label="Context compaction threshold (%)" name="context" type="number" min="10" max="100" required defaultValue={data.settings.context ?? 80} />
        <Field label="Reserve tokens" name="reserve" type="number" min="0" max="100000" required defaultValue={data.settings.reserve ?? 4096} />
      </div>
      <div><Button primary type="submit">Save worker preferences</Button></div>
    </form>
  </Card>;
}

export function Settings() {
  const { preview } = useWorkspace();
  return <div className="os-page">
    <PageTitle title="System settings" />
    <LocalNotice>Refresh, rows per page and the send shortcut are yours. An administrator sets everything else for the whole server.</LocalNotice>
    <Card title="Traffic capture" icon={LuActivity}>
      <Preference name="capture" title="Capture API traffic" description={'Record request paths, response codes and timings ' + (preview ? 'for this tab.' : 'on this server.')} />
      <Preference name="recording" title="LLM recording" description="Track new chat request metadata. Message content stays out of recordings." />
      <PreferenceList name="interval" title="Automatic refresh" description="Refresh data from the connected API." numeric
        options={[[0, 'Manual'], [30, '30 seconds'], [60, '1 minute'], [300, '5 minutes'], [900, '15 minutes']]} />
      <PreferenceList name="pageSize" title="Default rows per page" options={[10, 20, 50, 100]} numeric />
    </Card>
    <Card title="Chat input" icon={LuMessageSquare}>
      <PreferenceList name="sendKey" title="Send shortcut" description="Shift + Enter always adds a new line." options={['Enter', 'Ctrl + Enter']} />
    </Card>
    <div className="os-stack">
      <h2><LuSettings2 />Server preferences</h2>
      <p className="os-info">{preview ? 'These settings are local drafts. Server configuration and cloud permissions stay unchanged.'
        : 'These settings change how this server works. Cloud permissions stay unchanged.'}</p>
    </div>
    <Card title="Automatic agent traffic binding" icon={LuNetwork}>
      <Preference name="binding" title="Associate traffic with tasks" description="Group recorded requests by task and agent." fallback />
      <PreferenceList name="pacing" title="Request pacing" options={['Conservative', 'Standard', 'Custom']} fallback="Standard" />
      <PreferenceList name="proxy" title="Global proxy" options={['Server default', 'Direct', 'Managed proxy']} fallback="Server default" />
    </Card>
    <Card title="Operation constraints" icon={LuShieldCheck}>
      <Preference name="readOnly" title="Read-only assessment" description="Limit posture assessments to evidence collection." fallback />
      <Preference name="requireReview" title="Require remediation approval" description="Keep proposed changes in the review queue." fallback />
      <Preference name="withinScope" title="Restrict requests to the selected environment" fallback />
      <PreferenceList name="knowledge" title="Search provider" options={['Local knowledge base', 'Server default', 'Off']} fallback="Local knowledge base" />
      <PreferenceList name="interpreter" title="Interpreter" options={['Disabled', 'Managed runtime']} fallback="Disabled" />
    </Card>
    <WorkerSettings />
  </div>;
}
