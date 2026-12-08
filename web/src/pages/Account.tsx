import { useState, type FormEvent } from "react";
import { post } from "../api";
import { useAuth } from "../auth";
import { Card, ErrorBox, Field, Page, useAction } from "../ui";

export default function Account() {
  const { user, refresh } = useAuth();
  const [pw, setPw] = useState({ current: "", new: "", again: "" });
  const [mismatch, setMismatch] = useState(false);
  const change = useAction((b: object) => post("/api/me/password", b));
  const begin = useAction(() => post<{ secret: string; otpauth_uri: string }>("/api/me/totp"));
  const enable = useAction((code: string) => post("/api/me/totp/enable", { code }));
  const disable = useAction((b: object) => post("/api/me/totp/disable", b));
  const [code, setCode] = useState("");
  const [off, setOff] = useState({ password: "", code: "" });

  const submitPw = (e: FormEvent) => {
    e.preventDefault();
    if (pw.new !== pw.again) return setMismatch(true);
    setMismatch(false);
    change.mutate({ current: pw.current, new: pw.new }, { onSuccess: () => setPw({ current: "", new: "", again: "" }) });
  };

  return (
    <Page title="Account">
      <p>
        Signed in as <strong>{user?.username}</strong> ({user?.role === "admin" ? "admin" : "read-only"}).
      </p>
      <div className="grid2">
        <Card title="Change password">
          <form className="stack" onSubmit={submitPw}>
            <Field label="Current password">
              <input type="password" autoComplete="current-password" value={pw.current} onChange={(e) => setPw({ ...pw, current: e.target.value })} required />
            </Field>
            <Field label="New password" hint="At least 12 characters. Your other sessions are signed out.">
              <input type="password" autoComplete="new-password" minLength={12} value={pw.new} onChange={(e) => setPw({ ...pw, new: e.target.value })} required />
            </Field>
            <Field label="New password again">
              <input type="password" autoComplete="new-password" value={pw.again} onChange={(e) => setPw({ ...pw, again: e.target.value })} required />
            </Field>
            {mismatch && <div className="error">The new passwords differ.</div>}
            <ErrorBox error={change.error} />
            {change.isSuccess && <p className="ok-text">Password changed.</p>}
            <button type="submit" className="primary">
              Change password
            </button>
          </form>
        </Card>
        <Card title="Two-factor sign-in">
          {user?.totp_enabled ? (
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                disable.mutate(off, { onSuccess: () => refresh() });
              }}
            >
              <p className="ok-text">Two-factor sign-in is on.</p>
              <Field label="Password">
                <input type="password" value={off.password} onChange={(e) => setOff({ ...off, password: e.target.value })} required />
              </Field>
              <Field label="Current code">
                <input inputMode="numeric" value={off.code} onChange={(e) => setOff({ ...off, code: e.target.value })} required />
              </Field>
              <ErrorBox error={disable.error} />
              <button type="submit" className="danger">
                Turn off two-factor
              </button>
            </form>
          ) : begin.data ? (
            <form
              className="stack"
              onSubmit={(e) => {
                e.preventDefault();
                enable.mutate(code, { onSuccess: () => refresh() });
              }}
            >
              <p>Add this key to your authenticator app (or open the link on your phone), then enter the code it shows.</p>
              <code className="token" data-testid="totp-secret">{begin.data.secret}</code>
              <a href={begin.data.otpauth_uri}>otpauth link</a>
              <Field label="Code">
                <input inputMode="numeric" pattern="[0-9]{6}" value={code} onChange={(e) => setCode(e.target.value)} required />
              </Field>
              <ErrorBox error={enable.error} />
              <button type="submit" className="primary">
                Turn on two-factor
              </button>
            </form>
          ) : (
            <div className="stack">
              <p className="muted">Two-factor sign-in is off. With it on, signing in also needs a code from an authenticator app.</p>
              <ErrorBox error={begin.error} />
              <button className="primary" onClick={() => begin.mutate(undefined)}>
                Set up two-factor
              </button>
            </div>
          )}
        </Card>
      </div>
    </Page>
  );
}
