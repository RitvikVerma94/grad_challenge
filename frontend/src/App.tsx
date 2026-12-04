import { useEffect, useState } from 'react';
import { api, type RunSummary } from './api';
import { date, Field, Metrics, Notice, Status } from './components';
import NewAssessment from './NewAssessment';
import Assessment from './Assessment';
import oracleLogo from './assets/oracle-logo.svg';

const pages = ['Overview', 'Browser assessment', 'API assessment', 'Combined assessment'] as const;
type Page = typeof pages[number] | 'Assessment';
function location() {
  const [page, id = ''] = window.location.hash.slice(1).split('/');
  const match = page === 'new-assessment' ? 'Combined assessment' : pages.find(item => item.toLowerCase().replaceAll(' ', '-') === page);
  return { page: (page === 'assessment' && id ? 'Assessment' : match ?? 'Overview') as Page, id };
}

export default function App() {
  const [route, setRoute] = useState(location);
  const [zapKey, setZapKey] = useState('');
  const [connection, setConnection] = useState('Connecting');
  const [menuOpen, setMenuOpen] = useState(true);
  const creating = route.page !== 'Overview' && route.page !== 'Assessment';
  const assessmentType = route.page === 'Browser assessment' ? 'browser' : route.page === 'API assessment' ? 'api' : 'combined';
  useEffect(() => {
    const change = () => {
      const next = location();
      setRoute(next);
    };
    window.addEventListener('hashchange', change);
    return () => window.removeEventListener('hashchange', change);
  }, []);
  useEffect(() => {
    let mounted = true;
    async function check() {
      try { await api('/health'); if (mounted) setConnection('Connected'); }
      catch { if (mounted) setConnection('Unavailable'); }
    }
    void check();
    const timer = setInterval(check, 15000);
    return () => { mounted = false; clearInterval(timer); };
  }, []);
  function navigate(page: Page, id = '') {
    window.location.hash = page.toLowerCase().replaceAll(' ', '-') + (page === 'Assessment' && id ? `/${id}` : '');
  }
  return <div className="workspace">
    <a className="skip-link" href="#main">Skip to content</a>
    <header className="site-header">
      <div className="brand-bar">
        <button className="menu-button" aria-label="Toggle workspace navigation" aria-controls="workspace-nav" aria-expanded={menuOpen} onClick={() => setMenuOpen(open => !open)}>
          <svg viewBox="0 0 24 24" width="25" height="25" aria-hidden="true"><path d="M3 5h18M3 12h18M3 19h18" fill="none" stroke="currentColor" strokeWidth="1.6" /></svg>
        </button>
        <button className="brand-home" onClick={() => navigate('Overview')} aria-label="Application Assurance home"><img src={oracleLogo} alt="Oracle" /></button>
        <span className="product-name">Application Assurance</span>
        <div className="header-tools">
          <span className="connection-status"><span className={`connection-dot ${connection.toLowerCase()}`} />{connection}</span>
          <details className="local-connection"><summary>Local connection</summary>
            <div className="connection-panel"><Field label="ZAP MCP key" hint="Paste the security key from ZAP’s MCP Integration settings, not its API key. Leave blank if the service is configured without a key or the key is set on the server. Kept in memory and cleared on reload."><input type="password" placeholder="Paste your ZAP MCP security key" value={zapKey} onChange={e => setZapKey(e.target.value)} autoComplete="new-password" /></Field></div>
          </details>
        </div>
      </div>
      <nav id="workspace-nav" aria-label="Workspace" hidden={!menuOpen}>{pages.map(page => <button key={page} aria-current={route.page === page ? 'page' : undefined}
        className={route.page === page ? 'selected' : ''} onClick={() => navigate(page)}>{page}</button>)}</nav>
    </header>
    <main id="main" tabIndex={-1}><div className="topline">Application Assurance <span aria-hidden="true">/</span> {route.page}</div>
      {route.page === 'Overview' && <Overview onNew={() => navigate('Combined assessment')} onOpen={id => navigate('Assessment', id)} />}
      <div hidden={!creating}><NewAssessment key={assessmentType} title={creating ? route.page : 'Combined assessment'} assessmentType={assessmentType} zapKey={zapKey} onStarted={id => navigate('Assessment', id)} /></div>
      {route.page === 'Assessment' && <Assessment id={route.id} />}
    </main>
  </div>;
}

function Overview({ onNew, onOpen }: { onNew: () => void; onOpen: (id: string) => void }) {
  const [runs, setRuns] = useState<RunSummary[]>([]);
  const [error, setError] = useState('');
  const [loading, setLoading] = useState(true);
  async function refresh() {
    try { setRuns(await api<RunSummary[]>('/assessments')); setError(''); }
    catch (error) { setError((error as Error).message); }
    finally { setLoading(false); }
  }
  useEffect(() => { void refresh(); }, []);
  return <>
    <div className="hero"><div className="eyebrow">WEB &amp; API ASSESSMENT</div><h1>Application Assurance</h1>
      <p>Explore your applications and APIs with clear coverage, reproducible results, and evidence you can follow.</p>
      <button className="primary" onClick={onNew}>Create an assessment <span aria-hidden="true">→</span></button></div>
    {error && <Notice error>{error}</Notice>}
    <Metrics items={[
      ['Recent assessments', runs.length], ['Completed', runs.filter(run => run.status === 'completed').length],
      ['Latest finding instances', runs[0]?.findings ?? 0],
    ]} />
    <div className="heading-row"><h2>Assessment history</h2><button onClick={refresh}>Refresh history</button></div>
    {loading ? <Notice>Loading assessments…</Notice> : !runs.length && <Notice>Start with an authorised application base URL.</Notice>}
    {runs.map(run => <article className="history-row" key={run.id}>
      <div><strong className="break">{run.target}</strong><small>{date(run.started_at)} · {run.kind === 'browser' || run.kind === 'web' ? 'Browser' : run.kind === 'api' ? 'API' : 'Combined'} assessment</small></div>
      <Status value={run.status} /><button onClick={() => onOpen(run.id)} aria-label={`Open assessment ${run.id}`}>Open</button>
    </article>)}
  </>;
}
