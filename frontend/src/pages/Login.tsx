import { useState, FormEvent } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Eye, EyeOff, Activity, Lock, User, AlertCircle } from 'lucide-react';
import { useAuth } from '../context/AuthContext';

export default function LoginPage() {
  const { login } = useAuth();
  const navigate = useNavigate();

  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError('');
    setLoading(true);
    try {
      await login(username, password);
      navigate('/dashboard');
    } catch (err: any) {
      const msg = err.response?.data?.detail?.error?.message
        || err.response?.data?.detail
        || 'Authentication failed. Check credentials.';
      setError(typeof msg === 'string' ? msg : JSON.stringify(msg));
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen flex items-center justify-center relative overflow-hidden"
      style={{ background: 'radial-gradient(ellipse at 20% 50%, rgba(229,9,20,0.06) 0%, transparent 60%), radial-gradient(ellipse at 80% 20%, rgba(255,49,49,0.05) 0%, transparent 60%), #050505' }}>

      {/* Background grid */}
      <div className="absolute inset-0 opacity-20"
        style={{ backgroundImage: 'linear-gradient(rgba(229,9,20,0.1) 1px, transparent 1px), linear-gradient(90deg, rgba(229,9,20,0.1) 1px, transparent 1px)', backgroundSize: '60px 60px' }} />

      {/* Floating particles */}
      {[...Array(6)].map((_, i) => (
        <div key={i} className="absolute rounded-full opacity-10 animate-pulse"
          style={{
            width: `${[80, 120, 60, 100, 40, 90][i]}px`,
            height: `${[80, 120, 60, 100, 40, 90][i]}px`,
            background: `radial-gradient(circle, ${['#E50914', '#FF3131', '#FF6B00', '#E50914', '#FF3131', '#E50914'][i]}, transparent)`,
            top: `${[10, 70, 20, 60, 80, 40][i]}%`,
            left: `${[5, 85, 60, 15, 70, 40][i]}%`,
            animationDelay: `${i * 0.7}s`,
            animationDuration: `${3 + i}s`,
          }} />
      ))}

      <div className="relative z-10 w-full max-w-md px-6">
        {/* Header */}
        <div className="text-center mb-10">
          <div className="inline-flex items-center justify-center w-16 h-16 rounded-2xl mb-6 bg-[#111111] border border-[#262626]">
            <Activity className="w-8 h-8 text-[#E50914]" />
          </div>
          <h1 className="text-3xl font-bold text-gradient mb-2">Intrusence</h1>
          <p className="text-sm text-[#888888]">Intelligent Network Security Monitoring and Intrusion Detection Platform</p>
          <div className="flex items-center justify-center gap-2 mt-3">
            <span className="pulse-dot bg-[#FF3131]" style={{ color: '#FF3131' }} />
            <span className="text-xs text-[#888888]">System Operational · CIC-IDS2017</span>
          </div>
        </div>

        {/* Login Card */}
        <div className="glass-panel p-8">
          <div className="flex items-center gap-2 mb-6">
            <Lock size={16} className="text-[#FF3131]" />
            <h2 className="text-sm font-semibold text-[#888888] uppercase tracking-widest">SOC Authentication</h2>
          </div>

          {error && (
            <div className="flex items-start gap-3 p-4 rounded-xl mb-6 text-sm bg-[#181818] border border-red-500/40">
              <AlertCircle size={16} className="text-[#FF3131] mt-0.5 flex-shrink-0" />
              <span className="text-[#FF3131]">{error}</span>
            </div>
          )}

          <form onSubmit={handleSubmit} className="space-y-5">
            <div>
              <label className="block text-xs font-medium text-[#888888] mb-2 uppercase tracking-wider">Username</label>
              <div className="relative">
                <User size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#888888]" />
                <input
                  id="username"
                  type="text"
                  value={username}
                  onChange={(e) => setUsername(e.target.value)}
                  className="form-input pl-9"
                  placeholder="analyst"
                  autoComplete="username"
                  required
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-medium text-[#888888] mb-2 uppercase tracking-wider">Password</label>
              <div className="relative">
                <Lock size={15} className="absolute left-3 top-1/2 -translate-y-1/2 text-[#888888]" />
                <input
                  id="password"
                  type={showPassword ? 'text' : 'password'}
                  value={password}
                  onChange={(e) => setPassword(e.target.value)}
                  className="form-input pl-9 pr-10"
                  placeholder="••••••••"
                  autoComplete="current-password"
                  required
                />
                <button type="button" onClick={() => setShowPassword(!showPassword)}
                  className="absolute right-3 top-1/2 -translate-y-1/2 text-[#888888] hover:text-[#F5F5F5] transition-colors">
                  {showPassword ? <EyeOff size={15} /> : <Eye size={15} />}
                </button>
              </div>
            </div>

            <button
              id="login-submit"
              type="submit"
              disabled={loading || !username || !password}
              className="btn btn-primary w-full justify-center py-3 mt-2 text-sm font-semibold">
              {loading ? (
                <>
                  <svg className="spinner w-4 h-4" viewBox="0 0 24 24" fill="none">
                    <circle cx="12" cy="12" r="10" stroke="currentColor" strokeWidth="3" strokeOpacity="0.3" />
                    <path d="M12 2a10 10 0 0 1 10 10" stroke="currentColor" strokeWidth="3" strokeLinecap="round" />
                  </svg>
                  Authenticating...
                </>
              ) : (
                <>
                  <Shield size={15} />
                  Access SOC Dashboard
                </>
              )}
            </button>
          </form>

          <div className="mt-6 pt-5 border-t border-[#262626] text-center text-xs text-[#888888]">
            <p className="text-[#888888] mb-2">Secured with JWT · Rate-limited (5 attempts / 60s)</p>
            <div className="inline-block p-2.5 rounded-lg bg-[#181818] border border-[#262626] font-mono text-[11px] text-[#F5F5F5]">
              <span className="text-[#888888] font-sans block mb-1">Demo Credentials:</span>
              <div><span className="text-[#FF3131]">admin</span> / <span className="text-[#FF3131]">AdminPassword123!</span> (Admin)</div>
              <div><span className="text-[#FF6B00]">analyst</span> / <span className="text-[#FF6B00]">AnalystPassword123!</span> (Analyst)</div>
            </div>
          </div>
        </div>

        <p className="text-center text-xs text-[#888888] mt-6">
          B.Tech Cyber Security · CIC-IDS2017 Dataset · v1.0.0
        </p>
      </div>
    </div>
  );
}
