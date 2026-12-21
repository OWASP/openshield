import { lazy, Suspense } from 'react';
import { BrowserRouter, Routes, Route } from 'react-router';
import { DarkModeProvider } from './contexts/DarkModeContext';
import { I18nProvider } from './contexts/I18nContext';
import Layout from './components/layout/Layout';
import Discovery from './pages/Discovery';
import Prioritization from './pages/Prioritization';
import Monitoring from './pages/Monitoring';
import DetailedScan from './pages/DetailedScan';
import Compliance from './pages/Compliance';
import Drift from './pages/Drift';
import AILayer from './pages/AILayer';

const Console = lazy(() => import('./console/Console'));
const preview = /^\/preview(?:\/|$)/.test(window.location.pathname);

export default function App() {
  return (
    <DarkModeProvider>
      <I18nProvider>
        <BrowserRouter basename={preview ? '/preview' : '/'}>
          <Routes>
          {!preview && <Route element={<Layout />}>
            <Route path="monitoring"     element={<Monitoring />}     />
            <Route path="discovery"      element={<Discovery />}      />
            <Route path="prioritization" element={<Prioritization />} />
            <Route path="scan"           element={<DetailedScan />}   />
            <Route path="compliance"     element={<Compliance />}     />
            <Route path="drift"          element={<Drift />}          />
            <Route path="ai"             element={<AILayer />}        />
          </Route>}
          <Route path="*" element={
            <Suspense fallback={<p role="status" className="p-6">Opening OpenShield…</p>}>
              <Console preview={preview} />
            </Suspense>
          } />
          </Routes>
        </BrowserRouter>
      </I18nProvider>
    </DarkModeProvider>
  );
}
