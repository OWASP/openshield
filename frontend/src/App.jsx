import { lazy, Suspense } from 'react';
import { BrowserRouter } from 'react-router';
import { DarkModeProvider } from './contexts/DarkModeContext';
import { I18nProvider } from './contexts/I18nContext';

const Console = lazy(() => import('./console/Console'));
const preview = /^\/preview(?:\/|$)/.test(window.location.pathname);

export default function App() {
  return (
    <DarkModeProvider>
      <I18nProvider>
        <BrowserRouter basename={preview ? '/preview' : '/'}>
          <Suspense fallback={<p role="status" className="p-6">Opening OpenShield…</p>}>
            <Console preview={preview} />
          </Suspense>
        </BrowserRouter>
      </I18nProvider>
    </DarkModeProvider>
  );
}
