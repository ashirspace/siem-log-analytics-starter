export function LoadingState({ label = 'Loading…' }: { label?: string }) {
  return <div className="empty state-view" role="status"><span className="state-spinner" aria-hidden="true" />{label}</div>;
}

export function EmptyState({ label }: { label: string }) {
  return <div className="empty state-view"><span className="state-icon" aria-hidden="true">—</span>{label}</div>;
}

export function ErrorState({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : 'Something went wrong.';
  return <div className="error-banner" role="alert">{message}</div>;
}

export function PermissionDeniedState() {
  return <div className="error-banner" role="alert">You don't have permission to view this page.</div>;
}
