import { useEffect, useId, useRef, useState } from 'react';
import { LuCheck, LuChevronLeft, LuChevronRight, LuCopy, LuRefreshCw, LuSearch, LuX } from 'react-icons/lu';
import { useWorkspace } from './workspace';

export function PageTitle({ title, description, children }) {
  return <div className="os-title">
    <div><h1>{title}</h1>{description && <p>{description}</p>}</div>
    {children && <div className="os-row">{children}</div>}
  </div>;
}

export function Card({ title, icon: Icon, actions, children, className = '' }) {
  return <section className={'os-card ' + className}>
    {(title || actions) && <div className="os-between os-card-head">
      <h2>{Icon && <Icon />}{title}</h2>{actions}
    </div>}
    {children}
  </section>;
}

export function Button({ children, icon: Icon, primary, className = '', type = 'button', ...props }) {
  return <button type={type} className={['os-btn', primary ? 'os-primary' : '', children ? '' : 'os-icon', className].join(' ')} {...props}>
    {Icon && <Icon aria-hidden="true" />}{children}
  </button>;
}

export function Refresh() {
  const { refresh, status } = useWorkspace();
  return <Button icon={LuRefreshCw} disabled={status === 'Connecting'} onClick={refresh}>Refresh</Button>;
}

export function Badge({ children, tone }) {
  const name = String(tone || children).toLowerCase().replace(/[^a-z]/g, '');
  return <span className={'os-badge tone-' + name}>{children}</span>;
}

export function Tabs({ options, value, onChange, label, compact = false }) {
  return <div role="group" aria-label={label} className={'os-tabs' + (compact ? ' os-tiny' : '')}>
    {options.map(option => {
      const [id, text, Icon] = Array.isArray(option) ? option : [option, option];
      return <button type="button" key={id} aria-pressed={value === id} onClick={() => onChange(id)}>
        {Icon && <Icon />}{text}
      </button>;
    })}
  </div>;
}

export function Search({ value, onChange, placeholder = 'Search', ...props }) {
  return <label className="os-search"><LuSearch />
    <input type="search" aria-label={placeholder} placeholder={placeholder} value={value}
      onChange={event => onChange(event.target.value)} {...props} />
  </label>;
}

export function Select({ label, options, value, onChange, all, ...props }) {
  return <select aria-label={label} value={value} onChange={event => onChange(event.target.value)} {...props}>
    {all && <option value="">{all}</option>}
    {options.map(option => {
      const [id, text] = Array.isArray(option) ? option : [option, option];
      return <option key={id} value={id}>{text}</option>;
    })}
  </select>;
}

export function Field({ label, hint, children, ...props }) {
  const description = useId();
  return <label className="os-field">
    <span>{label}</span>
    {children || <input aria-label={label} aria-describedby={hint ? description : undefined} {...props} />}
    {hint && <small id={description}>{hint}</small>}
  </label>;
}

export function Switch({ label, checked, onChange, disabled }) {
  return <button type="button" role="switch" aria-checked={Boolean(checked)} aria-label={label}
    disabled={disabled} className="os-switch" onClick={() => onChange(!checked)}><span /></button>;
}

export function Setting({ title, description, children }) {
  return <div className="os-between os-setting">
    <div><h3>{title}</h3>{description && <p>{description}</p>}</div>
    {children}
  </div>;
}

export function Modal({ title, children, close, wide, drawer, className = '' }) {
  const ref = useRef(null);
  const id = useId();
  useEffect(() => {
    const dialog = ref.current;
    dialog.showModal();
    // showModal focuses the close button. A dialog built around a search starts there instead.
    dialog.querySelector('.os-search input')?.focus();
    return () => dialog.close();
  }, []);
  return <dialog ref={ref} aria-labelledby={id}
    className={['os-modal', wide ? 'os-wide' : '', drawer ? 'os-drawer' : '', className].join(' ')}
    onCancel={close} onClick={event => {
      if (event.target === ref.current) {
        const box = ref.current.getBoundingClientRect();
        if (event.clientX < box.left || event.clientX > box.right || event.clientY < box.top || event.clientY > box.bottom) close();
      }
    }}>
    <div className="os-between os-modal-title">
      <h2 id={id}>{title}</h2><Button icon={LuX} aria-label="Close" className="os-ghost" onClick={close} />
    </div>
    {children}
  </dialog>;
}

export function FormActions({ close, submit = 'Save', disabled, children }) {
  return <div className="os-row os-actions">
    {children}
    <Button onClick={close}>Cancel</Button>
    <Button primary type="submit" disabled={disabled}>{submit}</Button>
  </div>;
}

export function Copy({ text, label = 'Copy' }) {
  const [done, setDone] = useState(false);
  const { notify } = useWorkspace();
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setDone(true);
      setTimeout(() => setDone(false), 1800);
    } catch {
      notify('Clipboard unavailable. Select the text to copy it.');
    }
  }
  return <Button icon={done ? LuCheck : LuCopy} onClick={copy}>{done ? 'Copied' : label}</Button>;
}

export function Empty({ children }) {
  return <div className="os-empty">{children}</div>;
}

export function Table({ columns, rows, empty = 'No matching records.', paginate = true, label }) {
  const { data } = useWorkspace();
  const [size, setSize] = useState(data.settings.pageSize);
  const [page, setPage] = useState(1);
  const pages = Math.max(1, Math.ceil(rows.length / size));
  const current = Math.min(page, pages);
  const shown = paginate ? rows.slice((current - 1) * size, current * size) : rows;
  return <div className="os-table">
    <div className="os-scroll">
      <table aria-label={label}>
        <thead><tr>{columns.map(([heading], i) => <th scope="col" key={i}>{heading}</th>)}</tr></thead>
        <tbody>
          {shown.map(row => <tr key={row.id}>
            {columns.map(([, render], i) => <td key={i}>{typeof render === 'function' ? render(row) : row[render]}</td>)}
          </tr>)}
          {!rows.length && <tr><td colSpan={columns.length}><Empty>{empty}</Empty></td></tr>}
        </tbody>
      </table>
    </div>
    {paginate && <div className="os-between os-pages">
      <div className="os-row">
        <Select label="Rows per page" value={size} options={[10, 20, 50, 100]} onChange={n => { setSize(Number(n)); setPage(1); }} />
        per page <span>{rows.length.toLocaleString()} total</span>
      </div>
      {pages > 1 && <div className="os-row">
        <Button icon={LuChevronLeft} aria-label="Previous page" disabled={current === 1} onClick={() => setPage(current - 1)} />
        {current} / {pages}
        <Button icon={LuChevronRight} aria-label="Next page" disabled={current === pages} onClick={() => setPage(current + 1)} />
      </div>}
    </div>}
  </div>;
}

export function Facts({ items }) {
  return <dl className="os-facts">{items.map(([label, value]) => <div key={label}>
    <dt>{label}</dt><dd>{value ?? 'Unavailable'}</dd>
  </div>)}</dl>;
}

export function LocalNotice({ children }) {
  const { data, preview } = useWorkspace();
  if (preview) return null;
  return <p className="os-info">{!data.session ? 'Sign in to read and change what this server stores.'
    : children || (data.session.role === 'admin' ? 'Saved on your OpenShield server for everyone who signs in.'
      : 'Saved on your OpenShield server. Only an administrator can change this page.')}</p>;
}
