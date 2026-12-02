import { lazy, Suspense, useEffect, useRef, useState } from 'react';
import { Layout } from './components/Layout';
import { Routes, Link, useLocation } from './lib/router';
import { Spinner } from './components/ui';
import { Dashboard } from './pages/Dashboard';
import { CYSA_STUDY_ENABLED, PBQ_LAB_ENABLED } from './config';
import { lazyWithRetry } from './lib/pbq/lazy';

// Tool pages are code-split so the landing page stays small; the 250 KB resource dataset
// only loads with the directory/playbooks pages.
const IpPage = lazy(() => import('./pages/IpPage'));
const DnsPage = lazy(() => import('./pages/DnsPage'));
const DomainPage = lazy(() => import('./pages/DomainPage'));
const UrlPage = lazy(() => import('./pages/UrlPage'));
const SandboxPage = lazy(() => import('./pages/SandboxPage'));
const EmailPage = lazy(() => import('./pages/EmailPage'));
const PhishingPage = lazy(() => import('./pages/PhishingPage'));
const InvestigatePage = lazy(() => import('./pages/InvestigatePage'));
const NetworkPage = lazy(() => import('./pages/NetworkPage'));
const FilePage = lazy(() => import('./pages/FilePage'));
const UtilitiesPage = lazy(() => import('./pages/UtilitiesPage'));
const ResourcesPage = lazy(() => import('./pages/ResourcesPage'));
const PlaybooksPage = lazy(() => import('./pages/PlaybooksPage'));
// CySA+ Study is split off too, and each question set loads as its own chunk only when that quiz starts.
const CysaStudyPage = lazy(() => import('./pages/CysaStudyPage'));
// The PBQ lab and each topic's templates load on demand (one retry, then a "tap to reload" fallback).
const PbqPage = lazyWithRetry(() => import('./pages/PbqPage'));

function NotFound() {
  return (
    <div className="py-20 text-center">
      <p className="font-mono text-5xl text-teal">404</p>
      <p className="mt-2 text-muted">That page does not exist.</p>
      <Link to="/" className="mt-4 inline-block text-teal hover:underline">Back to the dashboard</Link>
    </div>
  );
}

/**
 * The phishing investigation stays mounted once opened, and is only hidden while another tool is showing. Jumping to the
 * URL, IP or domain tool from a result and coming back keeps the dashboard, the lookups still running and the scroll
 * position. It is cleared by a browser refresh, closing the tab, or "New analysis".
 */
function PersistentPhishingPage() {
  const { pathname } = useLocation();
  const active = pathname === '/phishing';
  const [opened, setOpened] = useState(active);
  useEffect(() => { if (active) setOpened(true); }, [active]);

  const scrollY = useRef(0);
  useEffect(() => {
    if (!active) return;
    const y = scrollY.current;
    if (y > 0) requestAnimationFrame(() => window.scrollTo(0, y));
    const remember = () => { scrollY.current = window.scrollY; };
    window.addEventListener('scroll', remember, { passive: true });
    return () => window.removeEventListener('scroll', remember);
  }, [active]);

  if (!opened) return null;
  return <div hidden={!active}><PhishingPage active={active} /></div>;
}

export function App() {
  return (
    <Layout>
      <Suspense fallback={<div className="py-10"><Spinner label="Loading" /></div>}>
        <Routes
          fallback={<NotFound />}
          routes={[
            { path: '/', render: () => <Dashboard /> },
            { path: '/ip', render: () => <IpPage /> },
            { path: '/dns', render: () => <DnsPage /> },
            { path: '/domain', render: () => <DomainPage /> },
            { path: '/url', render: () => <UrlPage /> },
            { path: '/sandbox', render: () => <SandboxPage /> },
            { path: '/email', render: () => <EmailPage /> },
            { path: '/phishing', render: () => null }, // rendered by PersistentPhishingPage
            { path: '/investigate', render: () => <InvestigatePage /> },
            { path: '/investigate/:id', render: (p) => <InvestigatePage id={p.id} /> },
            { path: '/file', render: () => <FilePage /> },
            { path: '/network', render: () => <NetworkPage /> },
            { path: '/utilities', render: () => <UtilitiesPage /> },
            { path: '/resources', render: () => <ResourcesPage /> },
            { path: '/playbooks', render: () => <PlaybooksPage /> },
            { path: '/playbooks/:id', render: (p) => <PlaybooksPage id={p.id} /> },
            ...(CYSA_STUDY_ENABLED ? [
              { path: '/cysa', render: () => <CysaStudyPage /> },
              { path: '/cysa/:set', render: (p: Record<string, string>) => <CysaStudyPage set={p.set} /> },
              { path: '/cysa/:set/:view', render: (p: Record<string, string>) => <CysaStudyPage set={p.set} view={p.view} /> },
              { path: '/cysa/:set/:view/:attempt', render: (p: Record<string, string>) => <CysaStudyPage set={p.set} view={p.view} attempt={p.attempt} /> },
            ] : []),
            ...(PBQ_LAB_ENABLED ? [{ path: '/pbq', render: () => <PbqPage /> }] : []),
          ]}
        />
        <PersistentPhishingPage />
      </Suspense>
    </Layout>
  );
}
