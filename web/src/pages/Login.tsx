import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { useLocation, useNavigate } from "react-router";
import { ApiError, get, post } from "../api";
import { useAuth } from "../auth";
import { ErrorBox, Field } from "../ui";

export default function Login() {
  const setup = useQuery({ queryKey: ["setup"], queryFn: () => get<{ needed: boolean }>("/api/setup") });
  return (
    <div className="login">
      <div className="login-box card">
        <div className="brand big">
          <img src="/favicon.svg" alt="" width={30} height={30} /> RustyNail
        </div>
        {setup.data?.needed ? <Setup onDone={() => setup.refetch()} /> : <SignIn />}
      </div>
    </div>
  );
}

function SignIn() {
  const { signIn } = useAuth();
  const nav = useNavigate();
  const loc = useLocation();
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [needTotp, setNeedTotp] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const [busy, setBusy] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(username, password, needTotp ? totp : undefined);
      const from = (loc.state as { from?: string } | null)?.from;
      nav(from && from !== "/login" ? from : "/", { replace: true });
    } catch (err) {
      if (err instanceof ApiError && err.body.totp_required) {
        setNeedTotp(true);
        setError(needTotp ? err : null);
      } else {
        setError(err);
      }
    } finally {
      setBusy(false);
    }
  };

  return (
    <form onSubmit={submit}>
      <h1>Sign in</h1>
      <Field label="Username">
        <input name="username" autoComplete="username" value={username} onChange={(e) => setUsername(e.target.value)} required autoFocus />
      </Field>
      <Field label="Password">
        <input name="password" type="password" autoComplete="current-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
      </Field>
      {needTotp && (
        <Field label="Two-factor code" hint="The 6-digit code from your authenticator app.">
          <input name="totp" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}" value={totp} onChange={(e) => setTotp(e.target.value)} required autoFocus />
        </Field>
      )}
      <ErrorBox error={error} />
      <button className="primary wide" type="submit" disabled={busy}>
        {busy ? "Signing in…" : "Sign in"}
      </button>
    </form>
  );
}

function Setup({ onDone }: { onDone: () => void }) {
  const [token, setToken] = useState("");
  const [username, setUsername] = useState("admin");
  const [password, setPassword] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [done, setDone] = useState(false);

  const submit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      await post("/api/setup", { token: token.trim(), username, password });
      setDone(true);
    } catch (err) {
      setError(err);
    }
  };

  if (done)
    return (
      <div>
        <h1>Admin created</h1>
        <p>Sign in with the account you just made.</p>
        <button className="primary wide" onClick={onDone}>
          Continue
        </button>
      </div>
    );
  return (
    <form onSubmit={submit}>
      <h1>First-time setup</h1>
      <p className="muted">
        No users exist yet. Paste the one-time setup token from the console's data directory
        (<code>setup-token</code>) and choose the first admin's name and password.
      </p>
      <Field label="Setup token">
        <input name="token" value={token} onChange={(e) => setToken(e.target.value)} required autoComplete="off" />
      </Field>
      <Field label="Admin username">
        <input name="username" value={username} onChange={(e) => setUsername(e.target.value)} required />
      </Field>
      <Field label="Password" hint="At least 12 characters.">
        <input name="password" type="password" minLength={12} autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} required />
      </Field>
      <ErrorBox error={error} />
      <button className="primary wide" type="submit">
        Create admin
      </button>
    </form>
  );
}
