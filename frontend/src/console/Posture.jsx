import { lazy, Suspense, useState } from 'react';
import { LuPlus, LuRefreshCw } from 'react-icons/lu';
import Loader from '../components/shared/Loader';
import { useI18n } from '../i18n/I18nState';
import { formatDate } from './catalog';
import { NewTask } from './Tasks';
import { useWorkspace } from './workspace';
import { Button, Empty, PageTitle, Select } from './ui';

const pages = {
  monitoring: lazy(() => import('../pages/Monitoring')),
  discovery: lazy(() => import('../pages/Discovery')),
  prioritization: lazy(() => import('../pages/Prioritization')),
  scan: lazy(() => import('../pages/DetailedScan')),
  compliance: lazy(() => import('../pages/Compliance')),
  drift: lazy(() => import('../pages/Drift')),
  ai: lazy(() => import('../pages/AILayer')),
};
// These describe one completed scan rather than every environment in scope.
const singleAccount = { monitoring: 'Score and trend describe', compliance: 'Compliance describes', ai: 'AI answers and CVE analysis use' };

export default function Posture({ name }) {
  const { data, scope, assessed, known, sessionId, status } = useWorkspace();
  const { t, locale, locales, setLocale } = useI18n();
  const [scanning, setScanning] = useState(false);
  const [reload, setReload] = useState(0);
  const Page = pages[name];
  // Wait for the account list so the page does not load twice.
  const ready = known('accounts') || status !== 'Connecting';
  const notices = data.accounts.filter(account => ['Failed', 'Incomplete'].includes(account.status) && (!scope || account.id === scope))
    .map(account => 'The latest assessment of ' + account.provider + ' ' + account.name
      + (account.status === 'Incomplete' ? ' is incomplete. Review the gaps in Tasks. ' : ' failed. ') + (account.synced
        ? 'The last completed assessment was ' + formatDate(account.synced) + '.' : 'It has no completed assessment.'));
  if (!scope && data.accounts.length > 1 && assessed) {
    notices.unshift('Showing all environments.' + (singleAccount[name]
      ? ' ' + singleAccount[name] + ' ' + assessed.provider + ' ' + assessed.name + ', the most recently assessed one.' : ''));
  }
  const unsupported = name === 'compliance' && scope && data.session && !assessed?.capabilities.includes('compliance');
  const scan = data.tasks.find(task => task.status === 'Completed' && (!assessed || task.account === assessed.id));
  return <div className="os-page">
    <PageTitle title={t('page.' + name + '.title')} description={t('page.' + name + '.subtitle')}>
      {assessed?.synced && <small>{t('scan.last', { date: formatDate(assessed.synced) })}</small>}
      <Select label={t('language.label')} value={locale} onChange={setLocale} options={locales.map(item => [item, t('language.' + item)])} />
      <Button icon={LuRefreshCw} onClick={() => setReload(value => value + 1)}>Refresh</Button>
      <Button primary icon={LuPlus} onClick={() => setScanning(true)}>{t('scan.run')}</Button>
    </PageTitle>
    {notices.length > 0 && <div className="os-info" role="status">{notices.map(text => <p key={text}>{text}</p>)}</div>}
    {unsupported ? <Empty>Compliance frameworks cover Azure environments. Choose an Azure environment to see results.</Empty>
      : !ready ? <Loader rows={6} /> : <Suspense fallback={<Loader rows={6} />}>
        <div className="os-posture"><Page key={[scope, sessionId, reload].join()} account={scope}
          assessed={assessed?.id || scope} scanId={scan?.id} /></div>
      </Suspense>}
    {scanning && <NewTask close={() => setScanning(false)} />}
  </div>;
}
