import { cloneElement, useId, type ReactElement, type ReactNode } from 'react';
import type { Row } from './api';

export const text = (value: unknown) => value == null ? '—' : typeof value === 'object' ? JSON.stringify(value) : String(value);
export const date = (value: string) => new Date(value).toLocaleString();

export function Notice({ children, error = false }: { children: ReactNode; error?: boolean }) {
  return <div className={`notice ${error ? 'error' : ''}`} role={error ? 'alert' : 'status'}>{children}</div>;
}

export function Status({ value }: { value: string }) {
  return <span className={`status ${value.toLowerCase().replaceAll(' ', '-')}`}>{value.replaceAll('_', ' ')}</span>;
}

export function Metrics({ items }: { items: [string, ReactNode][] }) {
  return <div className="metrics">{items.map(([label, value]) => <div className="metric" key={label}>
    <span>{label}</span><strong>{value}</strong>
  </div>)}</div>;
}

export function Json({ value }: { value: unknown }) {
  return <pre className="json">{JSON.stringify(value, null, 2)}</pre>;
}

export function Table({ rows, columns }: { rows: Row[]; columns?: string[] }) {
  if (!rows.length) return <p className="muted empty">No records yet.</p>;
  const keys = columns ?? [...new Set(rows.flatMap(Object.keys))];
  return <div className="table-scroll" tabIndex={0} aria-label="Scrollable records"><table>
    <thead><tr>{keys.map(key => <th key={key}>{key.replaceAll('_', ' ')}</th>)}</tr></thead>
    <tbody>{rows.map((row, index) => <tr key={index}>{keys.map(key => <td key={key}>{text(row[key])}</td>)}</tr>)}</tbody>
  </table></div>;
}

export function Section({ title, children, open = false }: { title: string; children: ReactNode; open?: boolean }) {
  return <details className="section" open={open || undefined}><summary>{title}</summary><div className="section-body">{children}</div></details>;
}

export function Field({ label, children, hint }: { label: string; children: ReactNode; hint?: string }) {
  const id = useId();
  return <div className="field"><label htmlFor={id}>{label}</label>
    {cloneElement(children as ReactElement<{ id: string; 'aria-describedby'?: string }>, {
      id, 'aria-describedby': hint ? `${id}-hint` : undefined,
    })}
    {hint && <small id={`${id}-hint`}>{hint}</small>}
  </div>;
}

export function Check({ name, children, checked = false, required = false, hint }: { name: string; children: ReactNode; checked?: boolean; required?: boolean; hint?: string }) {
  const id = useId();
  return <div><label className="check"><input name={name} type="checkbox" defaultChecked={checked} required={required}
    aria-describedby={hint ? id : undefined} /><span>{children}</span></label>
    {hint && <small className="check-help" id={id}>{hint}</small>}
  </div>;
}
