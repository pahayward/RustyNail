import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router";
import {
  del, get, post, put, type Group, type Node, type PolicyDetail, type PolicyRow, type SimResult, type VersionDetail,
  type VersionRow,
} from "../api";
import { useAuth } from "../auth";
import {
  AdminOnly, Card, ConfirmButton, Empty, ErrorBox, Field, fmtTime, Loading, Page, shortHash, useAction,
} from "../ui";

const EXAMPLE = `[settings]
admin_sources = ["10.0.0.0/8"]

[[zone]]
name = "lan"
subnets = ["10.0.0.0/24"]

[[zone]]
name = "wan"
interfaces = ["eth1"]

[[masquerade]]
out_zone = "wan"

[[rule]]
id = 10
name = "web out"
action = "allow"
in_zone = ["lan"]
out_zone = ["wan"]
proto = "tcp"
dport = ["80", "443"]
`;

export function Policies() {
  const nav = useNavigate();
  const list = useQuery({ queryKey: ["policies"], queryFn: () => get<PolicyRow[]>("/api/policies") });
  const [name, setName] = useState("");
  const create = useAction(
    (n: string) => post<{ id: number }>("/api/policies", { name: n, toml: EXAMPLE }),
    [["policies"]],
  );
  return (
    <Page title="Policies">
      <Card>
        <ErrorBox error={list.error || create.error} />
        {list.isLoading && <Loading />}
        {list.data && list.data.length === 0 && <Empty>No policies yet.</Empty>}
        {list.data && list.data.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Latest version</th>
                <th>Draft changed</th>
                <th>By</th>
              </tr>
            </thead>
            <tbody>
              {list.data.map((p) => (
                <tr key={p.id}>
                  <td>
                    <Link to={`/policies/${p.id}`}>{p.name}</Link>
                  </td>
                  <td>{p.latest_version ? `v${p.latest_version}` : <span className="muted">unpublished</span>}</td>
                  <td>{fmtTime(p.draft_updated_at)}</td>
                  <td>{p.draft_updated_by ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        <AdminOnly>
          <form
            className="inline"
            onSubmit={(e) => {
              e.preventDefault();
              create.mutate(name, { onSuccess: (r) => nav(`/policies/${r.id}`) });
            }}
          >
            <input aria-label="New policy name" placeholder="New policy name" value={name} onChange={(e) => setName(e.target.value)} required />
            <button type="submit" className="primary">
              Create policy
            </button>
          </form>
        </AdminOnly>
      </Card>
    </Page>
  );
}

export function PolicyEditor() {
  const { id } = useParams();
  const { isAdmin } = useAuth();
  const nav = useNavigate();
  const detail = useQuery({ queryKey: ["policy", id], queryFn: () => get<PolicyDetail>(`/api/policies/${id}`) });
  const versions = useQuery({
    queryKey: ["versions", id],
    queryFn: () => get<VersionRow[]>(`/api/policies/${id}/versions`),
  });
  const diff = useQuery({
    queryKey: ["diff", id],
    queryFn: () => get<{ from: string; changed: boolean; diff: string }>(`/api/policies/${id}/diff`),
  });
  // The unsaved edit; null shows the saved draft.
  const [text, setText] = useState<string | null>(null);
  const [comment, setComment] = useState("");
  const [result, setResult] = useState<{ valid: boolean; errors: string[] } | null>(null);
  const keys = [["policy", id!], ["diff", id!], ["versions", id!], ["policies"]];
  const save = useAction(
    (toml: string) => put<{ valid: boolean; errors: string[] }>(`/api/policies/${id}/draft`, { toml }),
    keys,
  );
  const publish = useAction(
    (c: string) => post<{ version_id: number; number: number }>(`/api/policies/${id}/publish`, { comment: c }),
    keys,
  );
  const remove = useAction(() => del(`/api/policies/${id}`), [["policies"]]);

  if (detail.isLoading) return <Loading />;
  if (!detail.data) return <ErrorBox error={detail.error} />;
  const d = detail.data;
  const dirty = text !== null && text !== d.draft_toml;
  const valid = result ? result.valid : d.valid;
  const errors = result ? result.errors : d.errors;

  return (
    <Page
      title={`Policy: ${d.policy.name}`}
      actions={
        <AdminOnly>
          {!d.policy.latest_version && (
            <ConfirmButton
              label="Delete policy"
              confirm="Delete this unpublished policy?"
              onConfirm={() => remove.mutate(undefined, { onSuccess: () => nav("/policies") })}
            />
          )}
        </AdminOnly>
      }
    >
      <div className="grid2 wide-left">
        <Card title={isAdmin ? "Draft (TOML)" : "Draft (TOML, read-only)"}>
          <textarea
            className="code"
            aria-label="Policy draft"
            spellCheck={false}
            readOnly={!isAdmin}
            value={text ?? d.draft_toml}
            onChange={(e) => setText(e.target.value)}
            rows={28}
          />
          <div className={"validation " + (valid ? "ok-text" : "bad-text")} data-testid="validation">
            {valid ? "Draft is valid." : "Draft is not valid:"}
            {!valid && (
              <ul>
                {errors.map((e, i) => (
                  <li key={i}>{e}</li>
                ))}
              </ul>
            )}
          </div>
          <ErrorBox error={save.error || publish.error || remove.error} />
          <AdminOnly>
            <div className="row">
              <button
                className="primary"
                disabled={!dirty || save.isPending}
                onClick={() =>
                  save.mutate(text!, {
                    onSuccess: async (r, saved) => {
                      setResult(r);
                      // The console rewrites the TOML in its own format: show that,
                      // unless the user has typed more since saving.
                      const fresh = await detail.refetch();
                      if (fresh.isSuccess) setText((t) => (t === saved ? null : t));
                    },
                  })
                }
              >
                Save draft
              </button>
              {dirty && <span className="muted">Unsaved changes</span>}
            </div>
          </AdminOnly>
        </Card>
        <div>
          <Card title="Changes since the latest version">
            {diff.data && !diff.data.changed && <Empty>The draft matches {diff.data.from}.</Empty>}
            {diff.data?.changed && <DiffView text={diff.data.diff} />}
            <AdminOnly>
              <form
                className="stack"
                onSubmit={(e) => {
                  e.preventDefault();
                  publish.mutate(comment, { onSuccess: () => setComment("") });
                }}
              >
                <Field label="Comment">
                  <input value={comment} onChange={(e) => setComment(e.target.value)} placeholder="What changed and why" />
                </Field>
                <button type="submit" className="primary" disabled={!valid || dirty || !diff.data?.changed}>
                  Publish new version
                </button>
                {dirty && <small className="muted">Save the draft before publishing.</small>}
              </form>
              {publish.data && <p className="ok-text">Published version {publish.data.number}.</p>}
            </AdminOnly>
          </Card>
          <Simulator policyId={Number(id)} versions={versions.data ?? []} />
        </div>
      </div>
      <Card title="Versions">
        {versions.data && versions.data.length === 0 && <Empty>Nothing published yet.</Empty>}
        {versions.data && versions.data.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>Version</th>
                <th>Published</th>
                <th>By</th>
                <th>Comment</th>
                <th>Hash</th>
                <th>Nodes enforcing</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {versions.data.map((v) => (
                <tr key={v.id}>
                  <td>
                    <Link to={`/versions/${v.id}`}>v{v.number}</Link>
                  </td>
                  <td>{fmtTime(v.created_at)}</td>
                  <td>{v.created_by ?? "—"}</td>
                  <td>{v.comment}</td>
                  <td className="mono">{shortHash(v.hash)}</td>
                  <td className="num">{v.nodes_active}</td>
                  <td className="right">
                    <Link to={`/versions/${v.id}`}>View / deploy</Link>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </Page>
  );
}

function DiffView({ text }: { text: string }) {
  return (
    <pre className="diff" data-testid="diff">
      {text.split("\n").map((l, i) => (
        <span key={i} className={l.startsWith("+") ? "add" : l.startsWith("-") ? "del" : l.startsWith("@@") ? "hunk" : ""}>
          {l + "\n"}
        </span>
      ))}
    </pre>
  );
}

function Simulator({ policyId, versions }: { policyId: number; versions: VersionRow[] }) {
  const [source, setSource] = useState("draft");
  const [f, setF] = useState({ src: "10.0.0.10", dst: "8.8.8.8", proto: "tcp", sport: "", dport: "443", in_zone: "", out_zone: "" });
  const run = useAction((b: object) => post<SimResult>("/api/simulate", b));
  const set = (k: keyof typeof f) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setF({ ...f, [k]: e.target.value });
  const submit = (e: FormEvent) => {
    e.preventDefault();
    const body: Record<string, unknown> = {
      src: f.src.trim(),
      dst: f.dst.trim(),
      proto: f.proto,
      sport: f.sport ? Number(f.sport) : 0,
      dport: f.dport ? Number(f.dport) : 0,
      in_zone: f.in_zone || null,
      out_zone: f.out_zone || null,
    };
    if (source === "draft") body.policy_id = policyId;
    else body.version_id = Number(source);
    run.mutate(body);
  };
  return (
    <Card title="Test a packet">
      <form className="sim" onSubmit={submit}>
        <Field label="Against">
          <select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="draft">Saved draft</option>
            {versions.map((v) => (
              <option key={v.id} value={v.id}>
                Version {v.number}
              </option>
            ))}
          </select>
        </Field>
        <Field label="Source">
          <input value={f.src} onChange={set("src")} required />
        </Field>
        <Field label="Destination">
          <input value={f.dst} onChange={set("dst")} required />
        </Field>
        <Field label="Protocol">
          <select value={f.proto} onChange={set("proto")}>
            <option>tcp</option>
            <option>udp</option>
            <option>icmp</option>
          </select>
        </Field>
        <Field label="Source port">
          <input value={f.sport} onChange={set("sport")} inputMode="numeric" />
        </Field>
        <Field label="Destination port">
          <input value={f.dport} onChange={set("dport")} inputMode="numeric" />
        </Field>
        <Field label="In zone">
          <input value={f.in_zone} onChange={set("in_zone")} placeholder="unknown" />
        </Field>
        <Field label="Out zone">
          <input value={f.out_zone} onChange={set("out_zone")} placeholder="unknown, or node" />
        </Field>
        <button type="submit">Evaluate</button>
      </form>
      <ErrorBox error={run.error} />
      {run.data && (
        <p className={"sim-result " + (run.data.action === "allow" ? "ok-text" : "bad-text")} data-testid="sim-result">
          <strong>{run.data.action}</strong>{" "}
          {run.data.default ? "(no rule matched: default deny)" : `by rule ${run.data.rule_id} (${run.data.rule_name})`}
        </p>
      )}
    </Card>
  );
}

export function VersionView() {
  const { id } = useParams();
  const v = useQuery({ queryKey: ["version", id], queryFn: () => get<VersionDetail>(`/api/versions/${id}`) });
  const nav = useNavigate();
  const restore = useAction(() => post<{ policy_id: number }>(`/api/versions/${id}/restore`), [["policy"], ["diff"]]);
  if (v.isLoading) return <Loading />;
  if (!v.data) return <ErrorBox error={v.error} />;
  const d = v.data;
  return (
    <Page
      title={`Version ${d.number}`}
      actions={
        <AdminOnly>
          <ConfirmButton
            label="Restore to draft"
            confirm="Replace the policy's draft with this version?"
            onConfirm={() => restore.mutate(undefined, { onSuccess: (r) => nav(`/policies/${r.policy_id}`) })}
          />
        </AdminOnly>
      }
    >
      <ErrorBox error={restore.error} />
      <p>
        <Link to={`/policies/${d.policy_id}`}>← Policy</Link> · published {fmtTime(d.created_at)} by {d.created_by ?? "—"} ·{" "}
        <span className="mono">{d.hash}</span>
      </p>
      {d.comment && <p className="muted">{d.comment}</p>}
      <div className="grid2 wide-left">
        <Card title="Policy (TOML)">
          <pre className="code">{d.toml}</pre>
        </Card>
        <AdminOnly>
          <DeployForm versionId={d.id} label={`version ${d.number}`} />
        </AdminOnly>
      </div>
    </Page>
  );
}

function DeployForm({ versionId, label }: { versionId: number; label: string }) {
  const nav = useNavigate();
  const nodes = useQuery({ queryKey: ["nodes"], queryFn: () => get<Node[]>("/api/nodes") });
  const groups = useQuery({ queryKey: ["groups"], queryFn: () => get<Group[]>("/api/groups") });
  const [kind, setKind] = useState("all");
  const [target, setTarget] = useState("");
  const [timeout, setTimeoutSecs] = useState(60);
  const deploy = useAction((b: object) => post<{ id: number }>("/api/deployments", b), [["nodes"], ["deployments"]]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    deploy.mutate(
      {
        version_id: versionId,
        target: kind === "all" ? { kind } : { kind, id: target },
        confirm_timeout_secs: timeout,
      },
      { onSuccess: (r) => nav(`/deployments/${r.id}`) },
    );
  };
  return (
    <Card title={`Deploy ${label}`}>
      <form className="stack" onSubmit={submit}>
        <Field label="Target">
          <select
            aria-label="Deploy target"
            value={kind}
            onChange={(e) => {
              setKind(e.target.value);
              setTarget("");
            }}
          >
            <option value="all">All nodes</option>
            <option value="group">A group</option>
            <option value="node">One node</option>
          </select>
        </Field>
        {kind === "group" && (
          <Field label="Group">
            <select value={target} onChange={(e) => setTarget(e.target.value)} required>
              <option value="">Choose…</option>
              {groups.data?.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </Field>
        )}
        {kind === "node" && (
          <Field label="Node">
            <select aria-label="Deploy node" value={target} onChange={(e) => setTarget(e.target.value)} required>
              <option value="">Choose…</option>
              {nodes.data
                ?.filter((n) => !n.revoked)
                .map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                  </option>
                ))}
            </select>
          </Field>
        )}
        <Field
          label="Confirm within (seconds)"
          hint="A node that cannot confirm with the console over a new connection in this time rolls back by itself."
        >
          <input type="number" min={5} max={3600} value={timeout} onChange={(e) => setTimeoutSecs(Number(e.target.value))} />
        </Field>
        <ErrorBox error={deploy.error} />
        <button type="submit" className="primary">
          Deploy
        </button>
      </form>
    </Card>
  );
}
