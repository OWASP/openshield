import { useState } from 'react';
import { Link } from 'react-router';
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import {
  LuActivity, LuArrowUpRight, LuBug, LuCircleCheck, LuNetwork, LuTarget, LuZap, LuShieldCheck, LuClock,
} from 'react-icons/lu';
import { countBySeverity } from '../utils/monitoring';
import { SEVERITY_DEFINITIONS } from '../utils/severity';
import { findingLink, formatDate, groupBy, taskLink, unique } from './catalog';
import { useWorkspace } from './workspace';
import { Badge, Card, Empty, PageTitle, Tabs } from './ui';

const compact = new Intl.NumberFormat('en', { notation: 'compact', maximumFractionDigits: 1 });
const units = value => compact.format(value).toLowerCase();
const series = [
  ['input', 'Input', '#3b82f6'],
  ['output', 'Output', '#8b5cf6'],
  ['cache', 'Cache read', '#20b98a'],
];
const ranges = [[7, '7d'], [30, '30d'], [90, '3mo'], [180, '6mo'], [365, '1y']];

function Metric({ icon: Icon, label, value, extra, to, children }) {
  return <Link className="os-card os-metric" to={to}>
    <span><Icon />{label}</span>
    <div><strong>{value}</strong> {extra}</div>
    <div className="os-row">{children}</div>
  </Link>;
}

function Usage({ usage, profiles }) {
  const [days, setDays] = useState(30);
  const [profile, setProfile] = useState('');
  const [mode, setMode] = useState('Tokens');
  const [today] = useState(() => new Date().setHours(0, 0, 0, 0));
  const start = new Date(today);
  start.setDate(start.getDate() - days + 1);
  const selected = usage.filter(row => (!profile || profile === row.profile) && Date.parse(row.time) >= start.getTime());
  const totals = { input: 0, output: 0, cache: 0 };
  const buckets = new Map();
  for (const item of [...selected].sort((a, b) => Date.parse(a.time) - Date.parse(b.time))) {
    const date = new Date(item.time).toLocaleDateString('en-GB', days > 90 ? { month: 'short', year: '2-digit' } : { day: 'numeric', month: 'short' });
    const bucket = buckets.get(date) || { date, input: 0, cache: 0, output: 0 };
    const portions = { input: item.input - item.cache, output: item.output, cache: item.cache };
    for (const key of Object.keys(portions)) {
      totals[key] += portions[key];
      bucket[key] += portions[key];
    }
    buckets.set(date, bucket);
  }
  const byDate = [...buckets.values()].map(bucket => {
    if (mode === 'Tokens') return bucket;
    const sum = bucket.input + bucket.output + bucket.cache;
    return { date: bucket.date, ...Object.fromEntries(series.map(([key]) => [key, sum ? 100 * bucket[key] / sum : 0])) };
  });
  const total = totals.input + totals.output + totals.cache;
  const rate = totals.input + totals.cache ? Math.round(100 * totals.cache / (totals.input + totals.cache)) + '%' : 'N/A';
  return <Card className="os-usage">
    <div className="os-between">
      <div className="os-row">
        <h2><LuZap />LLM token usage</h2>
        <Tabs compact label="Chart units" options={['Tokens', 'Share']} value={mode} onChange={setMode} />
      </div>
      {profiles.length > 0 && <Tabs label="Model profile" options={[[ '', 'All' ], ...profiles.map(p => [p.id, p.name])]}
        value={profile} onChange={setProfile} />}
    </div>
    <div className="os-chart-area">
      <div className="os-stack">
        <div><p>Total (input + output)</p><strong className="os-total">{selected.length ? units(total) : 'N/A'}</strong>
          <p>{unique(selected, 'task').length} tasks</p>
        </div>
        <div className="os-breakdown">
          {[series[0], series[2], series[1]].map(([key, name, color]) => <div key={key}>
            <div className="os-between"><span>{key === 'input' ? 'Input (uncached)' : name}</span>
              <b style={{ color }}>{selected.length ? units(totals[key]) : 'N/A'}</b>
            </div>
            <div className="os-track"><div style={{ background: color, width: (total ? totals[key] / total * 100 : 0) + '%' }} /></div>
          </div>)}
        </div>
        <div className="os-between os-cache">Cache hit rate <b className="tone-pending">{rate}</b></div>
      </div>
      <div className="os-chart">
        <div className="os-between">
          <div className="os-row">{series.map(([key, label, color]) => <span className="os-legend" key={key}>
            <i style={{ background: color }} />{label}</span>)}</div>
          <Tabs compact label="Time range" options={ranges} value={days} onChange={setDays} />
        </div>
        {!byDate.length ? <Empty>No token usage reported for this period.</Empty> :
          <ResponsiveContainer width="100%" height={200} minWidth={0}>
            <BarChart data={byDate} margin={{ top: 6, right: 5, left: 0, bottom: 0 }} maxBarSize={40}>
              <CartesianGrid vertical={false} stroke="var(--border)" />
              <XAxis dataKey="date" tickLine={false} axisLine={false} fontSize={12} tickMargin={7} minTickGap={24} stroke="var(--muted)" />
              <YAxis width={48} tickLine={false} axisLine={false} fontSize={12} stroke="var(--muted)"
                tickFormatter={n => mode === 'Tokens' ? units(n) : n + '%'} domain={[0, mode === 'Tokens' ? 'auto' : 100]} />
              <Tooltip cursor={false} contentStyle={{ background: 'var(--panel)', border: '1px solid var(--border)', borderRadius: 8, fontSize: 12 }}
                formatter={n => mode === 'Tokens' ? n.toLocaleString() : n.toFixed(1) + '%'} />
              {series.map(([key, name, color]) => <Bar key={key} name={name} dataKey={key} fill={color}
                stackId="tokens" radius={key === 'cache' ? [3, 3, 0, 0] : 0} isAnimationActive={false} />)}
            </BarChart>
          </ResponsiveContainer>}
      </div>
    </div>
  </Card>;
}

function More({ to, children = 'All' }) {
  return <Link to={to} className="os-row os-link">{children}<LuArrowUpRight /></Link>;
}

function Distribution({ items, field, icon, title, to }) {
  const groups = groupBy(items, field).sort((a, b) => b[1].length - a[1].length);
  return <Card icon={icon} title={title} actions={<More to={to} />}>
    {!items.length && <Empty>No records</Empty>}
    {groups.slice(0, 8).map(([name, group]) => <div key={name} className="os-distribution">
      <span>{name}</span><div className="os-track"><div style={{ width: group.length / items.length * 100 + '%' }} /></div><b>{group.length}</b>
    </div>)}
  </Card>;
}

export default function Dashboard() {
  const { data, preview, status, lastUpdate, known, scope } = useWorkspace();
  const { tasks, findings, assets, activity, usage, traffic, approvals } = data;
  const [filter, setFilter] = useState('');
  const counts = countBySeverity(findings);
  const active = tasks.filter(t => t.status === 'Running').length;
  const paused = tasks.filter(t => t.status === 'Paused').length;
  const updated = lastUpdate ? 'Updated ' + formatDate(lastUpdate, true) : status;
  const totals = usage.reduce((sum, row) => sum + row.input + row.output, 0);
  const events = activity.filter(event => !filter || event.type === filter);
  const value = (key, n) => known(key) ? n.toLocaleString() : 'N/A';
  const environments = data.accounts.filter(account => !scope || account.id === scope);
  const incomplete = environments.filter(account => account.status === 'Incomplete').length;
  return <div className="os-stack os-dashboard">
    <PageTitle title="Overview" description={preview ? 'System-wide status · Sample data' : 'Latest assessment · ' + updated} />
    {incomplete > 0 && <p className="os-alert" role="status">
      {incomplete === 1 ? 'One account has' : incomplete + ' accounts have'} incomplete evidence.
      Totals use the last completed scans. Open Tasks to review partial findings and coverage gaps.</p>}
    <div className="os-metrics">
      <Metric icon={LuTarget} label="Active tasks" to="/function/tasks" value={value('scans', active)} extra={known('scans') && '/ ' + tasks.length}>
        {active > 0 && <span className="tone-running">Running {active}</span>}
        {paused > 0 && <span className="tone-paused">Paused {paused}</span>}
        {known('scans') && <span className="tone-completed">Completed {tasks.filter(t => t.status === 'Completed').length}</span>}
      </Metric>
      <Metric icon={LuBug} label="Findings" to="/function/findings" value={value('findings', findings.length)}>
        {known('findings') && SEVERITY_DEFINITIONS.filter(level => level.id !== 'INFO' || counts.INFO).map(level =>
          <span key={level.id} className={'tone-' + level.id.toLowerCase()}>{level.label} {counts[level.id]}</span>)}
      </Metric>
      <Metric icon={LuNetwork} label="Cloud assets" to="/function/assets" value={value('resources', assets.length)}>
        {preview ? 'Shared across tasks' : 'Latest completed scans'}
      </Metric>
      <Metric icon={LuActivity} label="Traffic exchanges" to="/function/traffic" value={traffic.length}>
        <span className="os-legend"><i style={{ background: data.settings.capture ? 'var(--blue)' : 'var(--muted)' }} />
          {data.settings.capture ? 'Recording' : 'Off'}</span>
      </Metric>
      <Metric icon={LuZap} label="Token usage" to="/function/llm-records" value={usage.length ? units(totals) : 'N/A'}>
        {usage.length ? 'All profiles · Last year' : 'No reported usage'}
      </Metric>
    </div>
    {data.session && <Card title="Environments" icon={LuNetwork} actions={<More to="/function/sync">Asset sync</More>}>
      {!environments.length && <Empty>No cloud account is assigned to this session.</Empty>}
      {environments.map(account => <Link className="os-feed" key={account.id} to={account.scanId ? taskLink(account.scanId) : '/function/sync'}>
        <Badge>{account.status}</Badge><span className="os-truncate">{account.provider} · {account.name}</span>
        <span className="os-muted">{account.synced ? 'Last completed ' + formatDate(account.synced) : 'No completed assessment'}</span>
      </Link>)}
    </Card>}
    <Usage usage={usage} profiles={data.profiles} />
    <div className="os-two">
      <Card title="Activity feed" icon={LuActivity} actions={<More to="/system/logs">{activity.length} events</More>}>
        <div className="os-row">{groupBy(activity, 'type').map(([type, rows]) =>
          <button key={type} aria-pressed={filter === type} className="os-badge" onClick={() => setFilter(type === filter ? '' : type)}>
            {type} {rows.length}</button>)}</div>
        {!events.length && <Empty>No recent activity</Empty>}
        {events.slice(0, 8).map(event => <Link className="os-feed" key={event.id} to={event.task ? taskLink(event.task) : '/system/logs'}>
          <span className="os-muted">{formatDate(event.time, true)}</span>
          <Badge tone={event.level}>{event.type}</Badge><span className="os-truncate">{event.message}</span>
        </Link>)}
      </Card>
      <Card title="Findings" icon={LuBug} actions={<More to="/function/findings" />}>
        {!findings.length && <Empty>{known('findings') ? 'No findings' : 'Findings unavailable'}</Empty>}
        {findings.slice(0, 10).map(f => <Link className="os-feed" key={f.id} to={findingLink(f.id)}>
          <Badge>{f.severity}</Badge><span className="os-truncate">{f.ruleName}</span>
          <span className="os-muted os-truncate">{f.resourceName}</span>
        </Link>)}
      </Card>
    </div>
    <Card title="Tasks" icon={LuClock} actions={<More to="/function/tasks" />}>
      {!tasks.length && <Empty>{known('scans') ? 'No tasks' : 'Tasks unavailable'}</Empty>}
      {tasks.slice(0, 5).map(t => <Link className="os-feed" to={taskLink(t.id)} key={t.id}>
        <Badge>{t.status}</Badge><span className="os-truncate">{t.name}</span><span className="os-muted">{formatDate(t.started)}</span>
      </Link>)}
    </Card>
    <div className="os-three">
      <Distribution items={assets} field="category" icon={LuNetwork} title="Asset distribution" to="/function/assets" />
      <Distribution items={traffic} field="code" icon={LuActivity} title="Traffic status codes" to="/function/traffic" />
      <Card title="System status" icon={LuShieldCheck}>
        <Link className="os-feed" to="/system/intercept/approvals"><LuCircleCheck />Pending approvals
          <b>{value('reviews', approvals.filter(a => a.status === 'Pending').length)}</b></Link>
        <Link className="os-feed" to="/system/llm"><LuZap />Model profiles<b>{data.profiles.length}</b></Link>
        <Link className="os-feed" to="/system/tools"><LuActivity />Tools<b>{data.tools.length}</b></Link>
      </Card>
    </div>
  </div>;
}
