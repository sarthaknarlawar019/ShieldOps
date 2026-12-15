import { AlertCircle, Inbox, LoaderCircle } from 'lucide-react'
import type { ButtonHTMLAttributes, PropsWithChildren, ReactNode } from 'react'

export function Button({ className = '', variant = 'primary', ...props }: ButtonHTMLAttributes<HTMLButtonElement> & { variant?: 'primary' | 'secondary' }) {
  return <button className={`button ${variant} ${className}`} {...props} />
}

export function Badge({ children }: { children: string }) {
  return <span className={`badge badge-${children.toLowerCase().replaceAll(' ', '-')}`}>{children}</span>
}

export function PageHeader({ title, description, children }: PropsWithChildren<{ title: string; description: string }>) {
  return <div className="page-heading"><div><h1>{title}</h1><p>{description}</p></div>{children && <div className="page-actions">{children}</div>}</div>
}

export function Panel({ title, description, action, children }: PropsWithChildren<{ title: string; description?: string; action?: ReactNode }>) {
  return <section className="panel"><div className="panel-heading"><div><h2>{title}</h2>{description && <p>{description}</p>}</div>{action}</div>{children}</section>
}

export function Empty({ title, children }: PropsWithChildren<{ title: string }>) {
  return <div className="empty"><span><Inbox size={21} /></span><strong>{title}</strong>{children && <div>{children}</div>}</div>
}

export function ErrorMessage({ error }: { error: unknown }) {
  return error ? <div className="error" role="alert"><AlertCircle size={17} />{error instanceof Error ? error.message : 'Could not load this view'}</div> : null
}

export function Loading() {
  return <div className="loading" role="status"><LoaderCircle size={18} /> Loading…</div>
}

export function DataTable({ columns, children }: PropsWithChildren<{ columns: string[] }>) {
  return <div className="table-wrap"><table><thead><tr>{columns.map((column) => <th key={column} scope="col">{column}</th>)}</tr></thead><tbody>{children}</tbody></table></div>
}
