import { useEffect, useState } from 'react';
import { Link, NavLink, useLocation, useNavigate, useSearchParams } from 'react-router';
import {
  LuChevronsUpDown, LuEllipsisVertical, LuLayers, LuMoon, LuPanelLeft, LuSearch, LuSettings,
  LuSun, LuTarget, LuBug, LuNetwork, LuArrowUpRight, LuCheck, LuLogOut, LuLogIn,
} from 'react-icons/lu';
import Logo from '../components/shared/Logo';
import logoDark from '../../../docs/assets/openshield-logo-dark.png';
import logoLight from '../../../docs/assets/openshield-logo-light.png';
import { useDarkMode } from '../contexts/DarkModeContext';
import { api } from '../utils/api';
import { formatDate, matches, navigation, postureLinks, findingLink, taskLink } from './catalog';
import { useWorkspace } from './workspace';
import { Button, Field, Modal, Search, Select, Setting, Switch } from './ui';

function Sidebar({ show, close }) {
  const { isDark } = useDarkMode();
  const { data, scope, preview } = useWorkspace();
  const account = data.accounts.find(item => item.id === scope);
  return <>
    <Link className="os-brand" to="/dashboard" onClick={close} aria-label="OpenShield dashboard">
      <img className="os-project-logo" src={isDark ? logoDark : logoLight} alt="OpenShield" />
    </Link>
    <button type="button" className="os-scope" onClick={() => show('scope')} aria-label="Switch environment">
      <span className="os-square"><LuLayers /></span>
      <span className="os-scope-text"><strong>{account?.name || 'All environments'}</strong>
        <small>{account?.provider || 'Every account in scope'}</small></span>
      <LuChevronsUpDown size={13} />
    </button>
    <nav className="os-nav" aria-label="Console">
      {Object.entries(navigation).map(([group, items]) => <section key={group}>
        <h2>{group}</h2>
        {items.map(([path, name, Icon]) => <NavLink key={path} to={path} title={name}
          end={path === '/system/intercept'} onClick={close}><Icon /><span>{name}</span></NavLink>)}
      </section>)}
      <section><h2>Cloud posture{preview && ' · API'}</h2>
        {postureLinks.map(([path, name, Icon]) => preview
          ? <a key={path} href={path} title={'Open ' + name + ' in the API workspace'}><Icon /><span>{name}</span><LuArrowUpRight /></a>
          : <NavLink key={path} to={path} onClick={close} title={name}><Icon /><span>{name}</span></NavLink>)}
      </section>
    </nav>
    <button type="button" className="os-user" onClick={() => show('profile')} aria-label="Workspace menu">
      <span className="os-square">O</span><strong>OpenShield</strong><LuEllipsisVertical />
    </button>
  </>;
}

function Palette({ close }) {
  const { data, preview } = useWorkspace();
  const [query, setQuery] = useState('');
  const navigate = useNavigate();
  const results = [
    ...Object.values(navigation).flat(), ...(preview ? [] : postureLinks),
    ...data.tasks.map(task => [taskLink(task.id), task.name, LuTarget]),
    ...data.findings.map(f => [findingLink(f.id), f.ruleName + ' · ' + f.resourceName, LuBug]),
    ...data.assets.map(a => ['/function/assets?q=' + encodeURIComponent(a.name), a.name, LuNetwork]),
  ].filter(([path, label]) => matches(query, path, label));
  const [cursor, setCursor] = useState(0);
  function pick(path) {
    close();
    navigate(path);
  }
  function handleKeys(event) {
    if (!results.length) return;
    if (event.key === 'Enter') pick(results[cursor][0]);
    if (['ArrowDown', 'ArrowUp'].includes(event.key)) {
      event.preventDefault();
      const next = (cursor + (event.key === 'ArrowDown' ? 1 : -1) + results.length) % results.length;
      setCursor(next);
      document.getElementById('result-' + next)?.scrollIntoView({ block: 'nearest' });
    }
  }
  return <Modal title="Command palette" close={close} className="os-palette">
    <Search autoFocus placeholder="Search pages, tasks, findings and assets…" value={query}
      onChange={text => { setCursor(0); setQuery(text); }} onKeyDown={handleKeys} />
    <div className="os-choices">
      {results.map(([path, name, Icon], i) => <button type="button" id={'result-' + i}
        className={cursor === i ? 'chosen' : ''} key={path + i} onClick={() => pick(path)}>
        <Icon />{name}
      </button>)}
      {!results.length && <p>No matches.</p>}
    </div>
  </Modal>;
}

function ScopeMenu({ close }) {
  const { data, scope, setScope } = useWorkspace();
  const [query, setQuery] = useState('');
  const options = [{ id: '', name: 'All environments' }, ...data.accounts];
  return <Modal title="Switch environment" close={close}>
    <Search autoFocus placeholder="Search accounts" value={query} onChange={setQuery} />
    <div className="os-choices">
      {options.filter(a => matches(query, a.name, a.id)).map(a => <button type="button" key={a.id}
        onClick={() => { setScope(a.id); close(); }}>
        <LuLayers />{a.name} {a.provider && <small>{a.provider}</small>} {scope === a.id && <LuCheck />}
      </button>)}
    </div>
    <Link to="/function/assets" onClick={close} className="os-link">Manage cloud accounts</Link>
  </Modal>;
}

function signInPath({ pathname, search }) {
  return pathname === '/login' ? pathname + search : '/login?next=' + encodeURIComponent(pathname + search);
}

function Profile({ close }) {
  const { data, preview, changeSession, status } = useWorkspace();
  const location = useLocation();
  return <Modal title="Workspace" close={close}>
    {data.session && <p>Signed in as {data.session.subject} · {data.session.role}</p>}
    <p>{preview ? 'Sample data. Changes stay in this tab. No cloud requests are sent from the preview.' : api.getApiBase()}</p>
    <div className="os-choices">
      {!preview && (api.getToken()
        ? <button onClick={() => { changeSession(null); close(); }}><LuLogOut />Clear session</button>
        : <Link to={signInPath(location)} onClick={close}><LuLogIn />Sign in · {status}</Link>)}
      <Link to="/setup" onClick={close}><LuSettings />Workspace setup</Link>
      <a href={preview ? '/dashboard' : '/preview/dashboard'}><LuArrowUpRight />
        {preview ? 'Open API workspace' : 'Explore sample workspace'}</a>
    </div>
  </Modal>;
}

export default function Shell({ children }) {
  const { preview, error, lastUpdate, refresh, notice, storageError, status } = useWorkspace();
  const { isDark, toggle } = useDarkMode();
  const [panel, show] = useState('');
  const [collapsed, setCollapsed] = useState(() => localStorage.getItem('os.sidebar') === 'closed');
  const [layout, setLayout] = useState(() => localStorage.getItem('os.width') || 'Full width');
  const [sticky, setSticky] = useState(() => localStorage.getItem('os.sticky') === 'true');
  const location = useLocation();
  const close = () => show('');
  const detail = location.pathname.includes('/tasks/detail');
  useEffect(() => {
    localStorage.setItem('os.sidebar', collapsed ? 'closed' : 'open');
    localStorage.setItem('os.width', layout);
    localStorage.setItem('os.sticky', String(sticky));
  }, [collapsed, layout, sticky]);
  useEffect(() => {
    const name = [...Object.values(navigation).flat(), ...postureLinks].find(([path]) => path === location.pathname)?.[1];
    document.title = name ? name + ' · OpenShield' : 'OpenShield';
    window.scrollTo(0, 0);
  }, [location.pathname]);
  function toggleSidebar() {
    if (window.matchMedia('(max-width: 767px)').matches) show('mobile');
    else setCollapsed(value => !value);
  }
  useEffect(() => {
    function shortcut(event) {
      if (!(event.ctrlKey || event.metaKey) || document.querySelector('dialog[open]')) return;
      if (event.key.toLowerCase() === 'j') {
        event.preventDefault();
        show('search');
      }
      if (event.key.toLowerCase() === 'b' && !event.target.closest('input, textarea, [contenteditable]')) {
        event.preventDefault();
        toggleSidebar();
      }
    }
    window.addEventListener('keydown', shortcut);
    return () => window.removeEventListener('keydown', shortcut);
  }, []);
  return <div className={'os-console' + (collapsed ? ' os-collapsed' : '') + (layout === 'Centred' ? ' os-centred' : '')}>
    <a className="os-skip" href="#console-content">Skip to content</a>
    <aside className="os-sidebar"><Sidebar close={close} show={show} /></aside>
    <div className="os-body">
      <header className={'os-header' + (sticky ? ' os-sticky' : '') + (detail ? ' os-detail-header' : '')}>
        <div className="os-row">
          <Button className="os-ghost" icon={LuPanelLeft} aria-label="Toggle sidebar" onClick={toggleSidebar} />
          <button className="os-palette-button" onClick={() => show('search')} aria-label="Search">
            <LuSearch /><span>Search</span><kbd>⌘ J</kbd>
          </button>
        </div>
        <div className="os-row">
          <button className="os-status" onClick={() => show('profile')}>{preview ? 'Sample workspace' : status}</button>
          <Button primary icon={LuSettings} aria-label="Layout settings" onClick={() => show('layout')} />
          <Button primary icon={isDark ? LuSun : LuMoon} aria-label="Toggle theme" onClick={toggle} />
          <button className="os-avatar" aria-label="Account" onClick={() => show('profile')}>O</button>
        </div>
      </header>
      <main id="console-content" tabIndex={-1}>
        {error && <div className="os-alert os-between" role="alert">
          <span>{error} {status === 'Offline' && lastUpdate && 'Showing records from ' + formatDate(lastUpdate) + '.'}</span>
          <div className="os-row"><Button onClick={refresh}>Retry</Button>{!api.getToken() && <Link to={signInPath(location)}>Sign in</Link>}
            <a href="/preview/dashboard">View sample data</a></div>
        </div>}
        {storageError && <p role="alert">Browser storage is unavailable. Preview changes are in memory only.</p>}
        {children}
      </main>
    </div>
    {panel === 'mobile' && <Modal title="Navigation" close={close} className="os-mobile">
      <Sidebar close={close} show={show} />
    </Modal>}
    {panel === 'search' && <Palette close={close} />}
    {panel === 'scope' && <ScopeMenu close={close} />}
    {panel === 'profile' && <Profile close={close} />}
    {panel === 'layout' && <Modal title="Layout settings" close={close}>
      <Setting title="Content width"><Select label="Content width" options={['Full width', 'Centred']} value={layout} onChange={setLayout} /></Setting>
      <Setting title="Sticky header"><Switch label="Sticky header" checked={sticky} onChange={setSticky} /></Setting>
      <Setting title="Compact sidebar"><Switch label="Compact sidebar" checked={collapsed} onChange={setCollapsed} /></Setting>
      <Setting title="Dark theme"><Switch label="Dark theme" checked={isDark} onChange={toggle} /></Setting>
    </Modal>}
    {notice && <div className="os-toast" role="status">{notice}</div>}
  </div>;
}

export function Access({ setup = false }) {
  const { preview, changeSession } = useWorkspace();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  // Only a path inside this console is a valid destination.
  const next = /^\/(?![/\\])/.test(params.get('next')) ? params.get('next') : '/dashboard';
  return <div className="os-access os-card os-stack">
    <Logo showWordmark />
    <h1>{setup ? 'Workspace setup' : 'Sign in'}</h1>
    <p>API server · {api.getApiBase()}</p>
    {setup || preview ? <>
      <a className="os-btn os-primary" href="/login">Connect to OpenShield</a>
      <a className="os-btn" href="/preview/dashboard">Explore sample data</a>
    </> : <form onSubmit={event => {
      event.preventDefault();
      const token = new FormData(event.currentTarget).get('token').trim();
      if (!token) return;
      changeSession(token);
      navigate(next, { replace: true });
    }}>
      <Field name="token" type="password" label="Access token" autoComplete="off" required maxLength={8192}
        hint="Use a token issued by your OpenShield deployment. Refreshing clears it." />
      <Button type="submit" primary>{next === '/dashboard' ? 'Open dashboard' : 'Sign in and return'}</Button>
    </form>}
    <Link to="/dashboard" className="os-link">Back to dashboard</Link>
  </div>;
}
