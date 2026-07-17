export function LoadingState({ label = 'Loading…' }: { label?: string }) {
  return <div className="empty">{label}</div>;
}

export function EmptyState({ label }: { label: string }) {
  return <div className="empty">{label}</div>;
}

export function ErrorState({ error }: { error: unknown }) {
  const message = error instanceof Error ? error.message : 'Something went wrong.';
  return <div className="error-banner">{message}</div>;
}

export function PermissionDeniedState() {
  return <div className="error-banner">You don't have permission to view this page.</div>;
}
