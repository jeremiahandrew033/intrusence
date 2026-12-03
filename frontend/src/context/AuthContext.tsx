import { createContext, useContext, useState, useEffect, ReactNode } from 'react';
import client from '../api/client';

interface User { id: number; username: string; role: string; }
interface AuthContextType {
  user: User | null;
  login: (username: string, password: string) => Promise<void>;
  logout: () => Promise<void>;
  isAuthenticated: boolean;
  isLoading: boolean;
}
const AuthContext = createContext<AuthContextType | null>(null);

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null);
  const [isLoading, setIsLoading] = useState(true);
  useEffect(() => {
    // Remove legacy credentials; existing users sign in again.
    localStorage.removeItem('ainids_token');
    localStorage.removeItem('ainids_user');
    let active = true;
    client.get('/auth/me').then(res => { if (active) setUser(res.data); })
      .catch(() => { if (active) setUser(null); })
      .finally(() => { if (active) setIsLoading(false); });
    return () => { active = false; };
  }, []);
  const login = async (username: string, password: string) => {
    const res = await client.post('/auth/session', { username, password });
    setUser(res.data);
  };
  const logout = async () => {
    await client.post('/auth/logout');
    setUser(null);
  };
  return <AuthContext.Provider value={{ user, login, logout, isAuthenticated: !!user, isLoading }}>{children}</AuthContext.Provider>;
}
export function useAuth() {
  const ctx = useContext(AuthContext);
  if (!ctx) throw new Error('useAuth must be used within AuthProvider');
  return ctx;
}
