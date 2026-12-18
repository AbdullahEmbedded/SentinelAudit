import { useRef, useState, type FormEvent } from 'react';
import { Link } from 'react-router-dom';
import { ArrowLeft, ArrowRight, Eye, EyeOff, LoaderCircle, LockKeyhole } from 'lucide-react';
import { api, ApiClientError, type AuthUser } from '../services/api';
import { Brand, Sky } from './Brand';
import { Alert } from './ui/Alert';
import { Button } from './ui/Button';
import { Input } from './ui/Input';
import '../styles/brand.css';
import '../styles/login.css';

function loginMessage(error: unknown) {
  if (error instanceof ApiClientError) {
    if (error.status === 401) return 'Invalid email or password.';
    if (error.status === 429) return 'Too many attempts. Please try again later.';
  }
  if (error instanceof TypeError) return 'Unable to connect. Check your connection and try again.';
  return 'Unable to sign in right now. Please try again.';
}

export function PasswordInput({ disabled }: { disabled: boolean }) {
  const [visible, setVisible] = useState(false);
  const Icon = visible ? EyeOff : Eye;
  return (
    <div className="brand-password">
      <Input id="loginPassword" label="Password" name="password" autoComplete="current-password"
        type={visible ? 'text' : 'password'} placeholder="Enter your password" required disabled={disabled} />
      <button type="button" aria-label={visible ? 'Hide password' : 'Show password'}
        aria-controls="loginPassword" disabled={disabled} onClick={() => setVisible(!visible)}>
        <Icon size={20} aria-hidden="true" />
      </button>
    </div>
  );
}

export function Login({ onAuthenticated, expired }: { expired?: boolean; onAuthenticated: (user: AuthUser) => void }) {
  const pending = useRef(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (pending.current) return;
    const data = new FormData(event.currentTarget);
    pending.current = true;
    setBusy(true);
    setError('');
    try {
      const result = await api.login(String(data.get('email')).trim(), String(data.get('password')));
      onAuthenticated(result.user);
    } catch (failure) {
      setError(loginMessage(failure));
    } finally {
      pending.current = false;
      setBusy(false);
    }
  }

  return (
    <main className="sa-brand login">
      <div className="login-workspace">
        <nav aria-label="Home">
          <Brand home />
          <Link to="/" className="brand-text"><ArrowLeft size={16} aria-hidden="true" />Back to home</Link>
        </nav>
        <form aria-labelledby="login-title" onSubmit={submit}>
          <h1 id="login-title">Welcome back.</h1>
          <p>Sign in to your security workspace.</p>
          <Input label="Email address" name="email" id="loginEmail" type="email" autoComplete="username"
            placeholder="Enter your email" required disabled={busy} />
          <PasswordInput disabled={busy} />
          {expired && !error && <p role="alert">Your session has expired. Sign in again to continue.</p>}
          {error && <Alert variant="critical">{error}</Alert>}
          <Button type="submit" disabled={busy} aria-busy={busy}>
            {busy ? 'Signing in…' : 'Sign in'}
            {busy ? <LoaderCircle className="brand-loader" size={19} aria-hidden="true" /> :
              <ArrowRight size={18} aria-hidden="true" />}
          </Button>
          <span className="login-status" role="status">{busy && 'Signing in…'}</span>
          <small><LockKeyhole size={14} aria-hidden="true" />Authorized users only.</small>
        </form>
      </div>
      <aside aria-label="Cloud panorama">
        <Sky hideOnMobile />
        <div>
          <h2>Security starts<br />with awareness.</h2>
          <p>Inspect. Understand. Protect.</p>
        </div>
      </aside>
    </main>
  );
}
