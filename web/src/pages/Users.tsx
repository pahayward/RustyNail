import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { del, get, patch, post, type UserRow } from "../api";
import { useAuth } from "../auth";
import { Card, ConfirmButton, ErrorBox, Field, fmtTime, Loading, Page, useAction } from "../ui";

export default function Users() {
  const { user: me } = useAuth();
  const users = useQuery({ queryKey: ["users"], queryFn: () => get<UserRow[]>("/api/users") });
  const k = [["users"]];
  const update = useAction(({ id, ...b }: { id: number } & Record<string, unknown>) => patch(`/api/users/${id}`, b), k);
  const remove = useAction((id: number) => del(`/api/users/${id}`), k);
  const resetTotp = useAction((id: number) => post(`/api/users/${id}/reset-totp`), k);
  const create = useAction((b: object) => post("/api/users", b), k);
  const [form, setForm] = useState({ username: "", password: "", role: "readonly" });
  const [pwFor, setPwFor] = useState<number | null>(null);
  const [newPw, setNewPw] = useState("");

  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate(form, { onSuccess: () => setForm({ username: "", password: "", role: "readonly" }) });
  };

  return (
    <Page title="Users">
      <Card>
        <ErrorBox error={users.error || update.error || remove.error || resetTotp.error} />
        {users.isLoading && <Loading />}
        <table>
          <thead>
            <tr>
              <th>User</th>
              <th>Role</th>
              <th>Two-factor</th>
              <th>Status</th>
              <th>Created</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {users.data?.map((u) => {
              const locked = u.locked_until && new Date(u.locked_until).getTime() > Date.now();
              const self = u.id === me?.id;
              return (
                <tr key={u.id} data-testid={`user-${u.username}`}>
                  <td>
                    {u.username}
                    {self && <span className="muted"> (you)</span>}
                  </td>
                  <td>
                    <select
                      aria-label={`Role of ${u.username}`}
                      value={u.role}
                      disabled={self}
                      onChange={(e) => update.mutate({ id: u.id, role: e.target.value })}
                    >
                      <option value="admin">admin</option>
                      <option value="readonly">read-only</option>
                    </select>
                  </td>
                  <td>
                    {u.totp_enabled ? "on" : "off"}{" "}
                    {u.totp_enabled && !self && (
                      <ConfirmButton label="Reset" confirm="Turn off their two-factor?" onConfirm={() => resetTotp.mutate(u.id)} />
                    )}
                  </td>
                  <td>
                    {u.disabled ? <span className="badge bad">disabled</span> : <span className="badge ok">active</span>}
                    {locked && (
                      <>
                        {" "}
                        <span className="badge warn">locked</span>{" "}
                        <button onClick={() => update.mutate({ id: u.id, unlock: true })}>Unlock</button>
                      </>
                    )}
                  </td>
                  <td>{fmtTime(u.created_at)}</td>
                  <td className="right actions">
                    {!self && (
                      <button onClick={() => update.mutate({ id: u.id, disabled: !u.disabled })}>
                        {u.disabled ? "Enable" : "Disable"}
                      </button>
                    )}{" "}
                    {pwFor === u.id ? (
                      <form
                        className="inline"
                        onSubmit={(e) => {
                          e.preventDefault();
                          update.mutate({ id: u.id, password: newPw }, { onSuccess: () => { setPwFor(null); setNewPw(""); } });
                        }}
                      >
                        <input type="password" aria-label="New password" minLength={12} value={newPw} onChange={(e) => setNewPw(e.target.value)} required />
                        <button type="submit">Set</button>
                        <button type="button" onClick={() => setPwFor(null)}>
                          Cancel
                        </button>
                      </form>
                    ) : (
                      !self && <button onClick={() => setPwFor(u.id)}>Set password</button>
                    )}{" "}
                    {!self && (
                      <ConfirmButton label="Delete" confirm={`Delete ${u.username}?`} onConfirm={() => remove.mutate(u.id)} />
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </Card>
      <Card title="Add a user">
        <form className="inline" onSubmit={submit}>
          <Field label="Username">
            <input value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} required />
          </Field>
          <Field label="Password" hint="At least 12 characters.">
            <input
              type="password"
              autoComplete="new-password"
              minLength={12}
              value={form.password}
              onChange={(e) => setForm({ ...form, password: e.target.value })}
              required
            />
          </Field>
          <Field label="Role">
            <select value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
              <option value="readonly">read-only</option>
              <option value="admin">admin</option>
            </select>
          </Field>
          <button type="submit" className="primary">
            Add user
          </button>
        </form>
        <ErrorBox error={create.error} />
      </Card>
    </Page>
  );
}
