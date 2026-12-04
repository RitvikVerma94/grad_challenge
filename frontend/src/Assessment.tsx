import { useEffect, useState } from 'react';
import { api, evidenceUrl, isActive, type Row, type Run } from './api';
import { Json, Metrics, Notice, Section, Status, Table, text } from './components';

const allTabs = ['Agent & activity', 'API tests', 'Scanner findings', 'Evidence', 'Diagnostics', 'Coverage', 'Reports'];

export default function Assessment({ id }: { id: string }) {
  const [run, setRun] = useState<Run | null>(null);
  const [error, setError] = useState('');
  const [tab, setTab] = useState(allTabs[0]);
  const tabs = run?.assessment_type === 'browser' ? allTabs.filter(label => label !== 'API tests') : allTabs;
  const [refresh, setRefresh] = useState(0);
  const [stopping, setStopping] = useState(false);

  useEffect(() => {
    if (!id) return;
    let mounted = true;
    let timer: ReturnType<typeof setTimeout>;
    const controller = new AbortController();
    setRun(null);
    setTab(allTabs[0]);
    setError('');
    setStopping(false);
    async function poll() {
      try {
        const result = await api<Run>(`/assessments/${encodeURIComponent(id)}`, { signal: controller.signal });
        if (!mounted) return;
        setRun(result);
        setError('');
        if (isActive(result.status)) timer = setTimeout(poll, 2000);
      } catch (error) {
        if (mounted) {
          setError((error as Error).message);
          timer = setTimeout(poll, 5000);
        }
      }
    }
    void poll();
    return () => { mounted = false; controller.abort(); clearTimeout(timer); };
  }, [id, refresh]);

  async function cancel() {
    setStopping(true);
    try {
      await api(`/assessments/${encodeURIComponent(id)}/cancel`, { method: 'POST' });
    } catch (error) {
      setError((error as Error).message);
      setStopping(false);
    }
  }

  if (!id) return <Notice>Open an assessment from Overview or create a new one.</Notice>;
  if (!run) return <><h1>Assessment workspace</h1>{error ? <Notice error>{error}</Notice> : <Notice>Loading assessment…</Notice>}</>;
  const results = run.api_results ?? [];
  const active = isActive(run.status);
  const ai = run.ai ?? {};
  return <>
    <div className="heading-row"><h1>Assessment workspace</h1><button onClick={() => setRefresh(n => n + 1)}>Refresh</button></div>
    <p className="muted break">{run.target} · {run.id}</p>
    {error && <Notice error>{error} Retained results are shown below.</Notice>}
    <Metrics items={[
      ['Status', <Status value={run.status} />], ['Scanner findings', run.findings.length],
      [run.assessment_type === 'browser' ? 'Pages visited' : 'API tests executed', run.assessment_type === 'browser' ? (run.coverage.visits?.length ?? 0) : results.length],
      [run.assessment_type === 'browser' ? 'Application states' : 'Failed API tests', run.assessment_type === 'browser' ? (run.discovery_data?.states?.length ?? 0) : results.filter(r => r.passed === false).length],
    ]} />
    <p className="muted">Phase: {run.phase} · {run.execution_engine === 'langgraph-oci-discovery' ? 'OCI discovery' : 'Saved assessment'} · Duration: {run.duration_seconds == null ? 'in progress' : `${run.duration_seconds} seconds`}</p>
    {active ? <button className="danger" disabled={stopping} onClick={cancel}>{stopping ? 'Stopping and cleaning up…' : 'Stop assessment'}</button>
      : run.status !== 'completed' && <Notice>Assessment incomplete. Review activity, coverage, and retained partial results.</Notice>}
    <div className="tabs" role="tablist" aria-label="Assessment results">{tabs.map(label => <button key={label}
      role="tab" aria-selected={tab === label} id={`tab-${tabs.indexOf(label)}`} aria-controls="result-panel"
      onClick={() => setTab(label)} onKeyDown={event => {
        if (event.key === 'ArrowRight' || event.key === 'ArrowLeft') {
          const offset = event.key === 'ArrowRight' ? 1 : -1;
          const index = (tabs.indexOf(label) + offset + tabs.length) % tabs.length;
          setTab(tabs[index]);
          document.getElementById(`tab-${index}`)?.focus();
        }
      }}>{label}</button>)}</div>
    <div id="result-panel" role="tabpanel" aria-labelledby={`tab-${tabs.indexOf(tab)}`}>
      {tab === 'Agent & activity' && <>
        {ai.summary && <><h2>Agent outcome</h2><p className="preserve">{ai.summary}</p><p className="muted">AI narrative is advisory; recorded assertions and scanner evidence are authoritative.</p></>}
        {!!ai.decisions?.length && <Table rows={ai.decisions} />}
        <h2>Execution timeline</h2><Table rows={run.events} />
        <p className="muted">Cleanup: {run.cleanup}</p>
        {ai.explanations && <Section title="Earlier-version AI explanations"><Json value={ai.explanations} /></Section>}
      </>}
      {tab === 'API tests' && <>
        {!results.length && <Notice>No API test results in this assessment.</Notice>}
        {results.map((result, index) => <Section key={index} title={`${result.outcome === 'inconclusive' || result.passed === null ? 'INCONCLUSIVE' : result.expectation_source === 'observed' || result.outcome === 'observed' ? 'OBSERVED' : result.passed ? 'PASS' : 'FAIL'} · ${text(result.case_id)} · ${text(result.variant)} · ${text(result.method)} ${text(result.url)}`}>
          <p className="muted">HTTP {text(result.status)} · {text(result.duration_ms)} ms · {text(result.body_bytes)} response bytes</p>
          {!!result.test_category && <p className="muted">Test category: {text(result.test_category)}{result.mutation ? ` · ${text(result.mutation)}` : ''}</p>}
          {!!result.expectation_note && <Notice>{text(result.expectation_note)}</Notice>}
          <Table rows={(result.checks as Row[]) ?? []} />
          {!!(result.diagnostic_ids as string[] | undefined)?.length && <Section title="Related diagnostics"><Table rows={(run.diagnostics ?? []).filter(item => (result.diagnostic_ids as string[]).includes(String(item.id)))} /></Section>}
          <pre className="json">{text(result.body_preview)}</pre>
          <p className="muted">Preview is redacted and limited to 4,000 characters.</p>
          <Section title="Response headers"><Json value={result.response_headers} /></Section>
        </Section>)}
      </>}
      {tab === 'Scanner findings' && <Findings key={id} rows={run.findings} />}
      {tab === 'Evidence' && <>
        {!run.artifacts?.length && <Notice>No screenshots or traces retained for this assessment.</Notice>}
        <div className="evidence-grid">{run.artifacts?.map(artifact => <div className="panel" key={artifact.name}>
          <h3>{artifact.name}</h3>
          {artifact.kind === 'trace' ? <p className="muted">Local trace evidence for {artifact.identity ?? 'unknown identity'}. Open with Playwright Trace Viewer. A trace is evidence, not an executable replay.</p>
            : <a href={evidenceUrl(id, artifact.name)} target="_blank" rel="noreferrer"><img className="evidence-image" loading="lazy" src={evidenceUrl(id, artifact.name)} alt={`Captured application state: ${artifact.name}`} /></a>}
          <a className="button" href={evidenceUrl(id, artifact.name)} download={artifact.name}>Download {artifact.name}</a>
        </div>)}</div>
        <Section title="HTTP header evidence"><Json value={run.http_evidence} /></Section>
      </>}
      {tab === 'Coverage' && <Coverage run={run} />}
      {tab === 'Diagnostics' && <>
        <h2>Browser and request diagnostics</h2>
        <p className="muted">Errors and failed requests observed during an action are supporting evidence. They are not automatically failed tests or proof that the action caused the error. Expected HTTP rejections may appear here.</p>
        <Table rows={run.diagnostics ?? []} />
      </>}
      {tab === 'Reports' && (active ? <Notice>Reports will be available after this assessment stops.</Notice> : <div className="panel">
        <h2>Assessment reports</h2><p>Download this assessment’s results and evidence references.</p>
        <div className="actions">{['html', 'json'].map(format => <a className="button" key={format}
          href={`/assessments/${encodeURIComponent(id)}/report?format=${format}`} download>Download {format.toUpperCase()}</a>)}</div>
      </div>)}
    </div>
  </>;
}

function Findings({ rows }: { rows: Row[] }) {
  const [hidden, setHidden] = useState<string[]>([]);
  const severities = [...new Set(rows.map(row => text(row.severity)))].sort();
  return <>
    <p className="muted">ZAP scanner observations. Findings are not promoted to verified exploits by the model.</p>
    <fieldset className="filter"><legend>Severity</legend>{severities.map(severity => <label className="check" key={severity}>
      <input type="checkbox" checked={!hidden.includes(severity)} onChange={event => setHidden(values => event.target.checked ? values.filter(s => s !== severity) : [...values, severity])} />{severity}
    </label>)}</fieldset>
    {!rows.length && <Notice>No scanner findings in this assessment.</Notice>}
    {rows.filter(row => !hidden.includes(text(row.severity))).map((row, index) => <Section title={`${text(row.severity)} · ${text(row.title)}`} key={index}>
      <p className="break">{text(row.method)} {text(row.url)}</p>
      <p className="muted">Rule: {text(row.rule)} · Confidence: {text(row.confidence)} · {text(row.status)}</p>
      <h3>Description</h3><p className="preserve">{text(row.description)}</p>
      <h3>Evidence</h3><pre className="json">{text(row.evidence)}</pre>
      <h3>Remediation</h3><p className="preserve">{text(row.remediation)}</p>
    </Section>)}
  </>;
}

function Coverage({ run }: { run: Run }) {
  const data = run.discovery_data ?? {};
  const summary = run.coverage.summary ?? {};
  const dimensions = ['discovered', 'observed', 'tested', 'verified', 'failed', 'blocked', 'unexplored'];
  return <>
    {run.discovery && <>
      <h2>{run.assessment_type === 'browser' ? 'Browser coverage' : run.assessment_type === 'api' ? 'API coverage' : 'Combined coverage'}</h2>
      <Metrics items={[
        ['Application states', summary.states ?? 0], ['Observed operations', summary.observed ?? 0], ['Tested operations', summary.tested ?? 0],
      ]} />
      <Table rows={dimensions.map(key => ({ 'Coverage dimension': key, Operations: summary[key] ?? 0 }))} />
      <p className="muted">{run.coverage.stop_reason ?? 'Assessment in progress'}</p>
      <h3>API inventory</h3><p className="muted">Discovery, execution and verification are independent dimensions.</p>
      <Table rows={data.operations ?? []} columns={['method', 'path', ...dimensions]} />
      <Section title="Operation samples, shapes and correlations"><Json value={data.operations ?? []} /></Section>
      {Object.entries({ states: 'Application states', edges: 'Action edges', queue: 'Discovery queue', assertions: 'Assertions and reduced journeys', replays: 'Replay attempts', resources: 'Disposable resources and cleanup', adapters: 'Optional adapters' }).map(([key, title]) =>
        <Section title={title} key={key}><Table rows={data[key] ?? []} /></Section>)}
    </>}
    <h3>Declared origins</h3><Json value={run.allowed_origins ?? [run.target]} />
    <h3>HTTP requests</h3><Table rows={run.coverage.requests ?? run.coverage.visits ?? []} />
    {!!run.coverage.blocked_requests?.length && <><Notice>{run.coverage.blocked_requests.length} requests were blocked or failed.</Notice><Table rows={run.coverage.blocked_requests} /></>}
    <Section title="Assessment limitations"><ul>{run.limitations.map((item, index) => <li key={index}>{item}</li>)}</ul></Section>
  </>;
}
