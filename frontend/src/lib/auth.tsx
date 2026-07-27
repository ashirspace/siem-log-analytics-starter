import { createContext, useContext, useEffect, useState, type ReactNode } from 'react';
import { apiV2, clearTokens, getAccessToken, getRefreshToken, setTokens } from './apiClient';

export interface AuthUser {
  sub: string;
  tenantId: string;
  role: string;
  email: string;
}

interface AuthContextValue {
  user: AuthUser | null;
  loading: boolean;
  login: (email: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
}

const AuthContext = createContext<AuthContextValue | undefined>(undefined);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<AuthUser | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    if (!getAccessToken() && !getRefreshToken()) {
      setLoading(false);
      return;
    }
    apiV2<AuthUser>('/api/auth/me')
      .then(setUser)
      .catch(() => clearTokens())
      .finally(() => setLoading(false));
  }, []);

  async function login(email: string, password: string): Promise<void> {
    interface LoginResponse {
      accessToken: string;
      refreshToken: string;
      user: { id: string; tenantId: string; role: string; email: string };
    }
    const data = await apiV2<LoginResponse>('/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ email, password })
    });
    setTokens(data.accessToken, data.refreshToken);
    setUser({ sub: data.user.id, tenantId: data.user.tenantId, role: data.user.role, email: data.user.email });
  }

  async function logout(): Promise<void> {
    const refreshToken = getRefreshToken();
    clearTokens();
    setUser(null);
    if (refreshToken) {
      await apiV2('/api/auth/logout', { method: 'POST', body: JSON.stringify({ refreshToken }) }).catch(() => undefined);
    }
  }

  return <AuthContext.Provider value={{ user, loading, login, logout }}>{children}</AuthContext.Provider>;
}

export function useAuth(): AuthContextValue {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
