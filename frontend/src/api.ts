export type Row = Record<string, unknown>;

export interface RunSummary {
  kind?: string;
  id: string;
  target: string;
  status: string;
  started_at: string;
  findings: number;
  api_tests: number;
}

export interface Artifact {
  name: string;
  kind: string;
  identity?: string;
  state_id?: string;
  action_id?: string;
}

export interface Run {
  assessment_type?: 'browser' | 'api' | 'combined';
  id: string;
  target: string;
  status: string;
  phase: string;
  started_at: string;
  duration_seconds: number | null;
  execution_engine?: string;
  discovery?: boolean;
  findings: Row[];
  api_results?: Row[];
  events: Row[];
  cleanup: string;
  ai?: { summary?: string; decisions?: Row[]; explanations?: unknown; calls?: number };
  artifacts?: Artifact[];
  diagnostics?: Row[];
  http_evidence: unknown;
  allowed_origins?: string[];
  limitations: string[];
  limits?: { actions: number; requests: number; seconds: number };
  discovery_data?: Record<string, Row[]>;
  coverage: {
    summary?: Record<string, number>;
    stop_reason?: string;
    requests?: Row[];
    visits?: Row[];
    blocked_requests?: Row[];
  };
}

export const isActive = (status: string) => ['queued', 'running'].includes(status);
export const evidenceUrl = (id: string, name: string) =>
  `/assessments/${encodeURIComponent(id)}/evidence/${encodeURIComponent(name)}`;

export async function api<T>(path: string, options: RequestInit = {}): Promise<T> {
  let response: Response;
  try {
    response = await fetch(path, {
      ...options,
      headers: { 'Content-Type': 'application/json', ...options.headers },
      cache: 'no-store',
      signal: options.signal ? AbortSignal.any([options.signal, AbortSignal.timeout(15000)]) : AbortSignal.timeout(15000),
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new Error('Unable to connect to the assessment service. Please retry shortly. If you just started an assessment, retry without changing inputs to check the same request.');
  }
  if (!response.ok) {
    const body = await response.json().catch(() => ({}));
    const detail = body.detail;
    // Pydantic errors can contain submitted credentials. Show locations and messages only.
    const message = Array.isArray(detail)
      ? detail.map((item: { loc?: string[]; msg?: string }) => `${item.loc?.join('.')}: ${item.msg}`).join('; ')
      : typeof detail === 'string' ? detail : `Request failed (${response.status}).`;
    throw new Error(message);
  }
  return response.json();
}
