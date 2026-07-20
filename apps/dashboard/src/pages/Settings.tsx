import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router-dom';
import { ApiError, apiV2 } from '../lib/apiClient';
import { useAuth } from '../lib/auth';
import type { UserAccount, UserRole } from '../types-v2';
import { ErrorState, LoadingState } from '../components/StateViews';

const ROLES: UserRole[] = ['super_admin', 'security_admin', 'soc_manager', 'soc_analyst', 'read_only', 'integration_service'];

export function SettingsPage() {
  const { user } = useAuth();
  const isAdmin = user?.role === 'super_admin';

  return (
    <>
      <div className="topbar">
        <div>
          <p className="eyebrow">Settings</p>
          <h1>Account &amp; access</h1>
          <p className="page-description">Manage your profile, credentials, and workspace access controls.</p>
        </div>
      </div>

      <MyAccountSection />
      {isAdmin && <UserManagementSection />}
    </>
  );
}

function MyAccountSection() {
  const { user, logout } = useAuth();
  const navigate = useNavigate();
  const [currentPassword, setCurrentPassword] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [formError, setFormError] = useState('');
  const [success, setSuccess] = useState(false);

  const changePasswordMutation = useMutation({
    mutationFn: () => apiV2('/api/auth/me/password', { method: 'PATCH', body: JSON.stringify({ currentPassword, newPassword }) }),
    onSuccess: () => {
      setSuccess(true);
      setTimeout(() => {
        void logout().then(() => navigate('/login'));
      }, 1800);
    }
  });

  function submit(event: React.FormEvent) {
    event.preventDefault();
    setFormError('');
    if (newPassword.length < 8) {
      setFormError('New password must be at least 8 characters.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setFormError("New password and confirmation don't match.");
      return;
    }
    changePasswordMutation.mutate();
  }

  return (
    <section className="panel chart-panel">
      <div className="panel-heading">
        <div>
          <p className="eyebrow">{user?.role}</p>
          <h2>My account — {user?.email}</h2>
        </div>
      </div>
      <div style={{ padding: 18 }}>
        {success ? (
          <div className="summary">Password changed. You'll be signed out in a moment — log back in with your new password.</div>
        ) : (
          <form onSubmit={submit} style={{ maxWidth: 380 }}>
            <label style={{ display: 'block', marginBottom: 12 }}>
              <small className="muted">Current password</small>
              <input
                type="password"
                value={currentPassword}
                onChange={(e) => setCurrentPassword(e.target.value)}
                style={{ width: '100%' }}
                required
              />
            </label>
            <label style={{ display: 'block', marginBottom: 12 }}>
              <small className="muted">New password (min. 8 characters)</small>
              <input
                type="password"
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                style={{ width: '100%' }}
                required
              />
            </label>
            <label style={{ display: 'block', marginBottom: 16 }}>
              <small className="muted">Confirm new password</small>
              <input
                type="password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                style={{ width: '100%' }}
                required
              />
            </label>
            {formError && <div className="error-banner">{formError}</div>}
            {changePasswordMutation.error && <div className="error-banner">{(changePasswordMutation.error as Error).message}</div>}
            <button type="submit" disabled={changePasswordMutation.isPending}>
              {changePasswordMutation.isPending ? 'Changing…' : 'Change password'}
            </button>
          </form>
        )}
      </div>
    </section>
  );
}

function UserManagementSection() {
  const queryClient = useQueryClient();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState<UserRole>('soc_analyst');
  const [createError, setCreateError] = useState('');

  const usersQuery = useQuery({ queryKey: ['users'], queryFn: () => apiV2<UserAccount[]>('/api/v2/users') });

  const createMutation = useMutation({
    mutationFn: () => apiV2('/api/v2/users', { method: 'POST', body: JSON.stringify({ email, password, role }) }),
    onSuccess: () => {
      setEmail('');
      setPassword('');
      setRole('soc_analyst');
      setCreateError('');
      void queryClient.invalidateQueries({ queryKey: ['users'] });
    },
    onError: (err) => setCreateError(err instanceof Error ? err.message : 'Unable to create user')
  });

  const updateMutation = useMutation({
    mutationFn: ({ id, patch }: { id: string; patch: Partial<Pick<UserAccount, 'role' | 'active'>> }) =>
      apiV2(`/api/v2/users/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
    onSuccess: () => void queryClient.invalidateQueries({ queryKey: ['users'] })
  });

  return (
    <section className="panel chart-panel" style={{ marginTop: 16 }}>
      <div className="panel-heading">
        <div>
          <p className="eyebrow">super_admin only</p>
          <h2>User management</h2>
        </div>
        <span className="count-pill">{usersQuery.data?.length ?? 0}</span>
      </div>
      <div style={{ padding: 18 }}>
        <form
          onSubmit={(event) => {
            event.preventDefault();
            createMutation.mutate();
          }}
          className="filters"
          style={{ gridTemplateColumns: '1.4fr 1fr 1fr auto', borderBottom: 'none', padding: 0, marginBottom: 18, alignItems: 'end' }}
        >
          <label>
            <small className="muted">Email</small>
            <input type="email" value={email} onChange={(e) => setEmail(e.target.value)} required />
          </label>
          <label>
            <small className="muted">Temporary password</small>
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} minLength={8} required />
          </label>
          <label>
            <small className="muted">Role</small>
            <select value={role} onChange={(e) => setRole(e.target.value as UserRole)}>
              {ROLES.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </label>
          <button type="submit" disabled={createMutation.isPending}>
            {createMutation.isPending ? 'Creating…' : 'Create user'}
          </button>
        </form>
        {createError && <div className="error-banner">{createError}</div>}

        {usersQuery.isLoading && <LoadingState label="Loading users…" />}
        {usersQuery.error && <ErrorState error={usersQuery.error} />}

        {usersQuery.data && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th>Email</th>
                  <th>Role</th>
                  <th>Status</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {usersQuery.data.map((row) => (
                  <tr key={row.id}>
                    <td>
                      <strong>{row.email}</strong>
                      {row.displayName && <small>{row.displayName}</small>}
                    </td>
                    <td>
                      <select
                        value={row.role}
                        disabled={updateMutation.isPending}
                        onChange={(e) => updateMutation.mutate({ id: row.id, patch: { role: e.target.value as UserRole } })}
                      >
                        {ROLES.map((r) => (
                          <option key={r} value={r}>
                            {r}
                          </option>
                        ))}
                      </select>
                    </td>
                    <td>
                      <button
                        className="secondary"
                        style={{ fontSize: 11, padding: '6px 9px' }}
                        disabled={updateMutation.isPending}
                        onClick={() => updateMutation.mutate({ id: row.id, patch: { active: !row.active } })}
                      >
                        {row.active ? 'Active — deactivate' : 'Inactive — reactivate'}
                      </button>
                    </td>
                    <td>{new Date(row.createdAt).toLocaleDateString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        {updateMutation.error instanceof ApiError && (
          <div className="error-banner" style={{ marginTop: 12 }}>
            {updateMutation.error.message}
          </div>
        )}
      </div>
    </section>
  );
}
