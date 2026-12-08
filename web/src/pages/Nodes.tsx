import { useState, type FormEvent } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link, useNavigate, useParams } from "react-router";
import { del, get, patch, post, type Group, type JoinToken, type Node } from "../api";
import {
  AdminOnly, Card, ConfirmButton, Empty, ErrorBox, fmtAgo, fmtTime, Loading, OnlineBadge, Page, ReadOnly,
  shortHash, StateBadge, TimeChart, useAction,
} from "../ui";

const useNodes = () =>
  useQuery({ queryKey: ["nodes"], queryFn: () => get<Node[]>("/api/nodes"), refetchInterval: 5000 });
const useGroups = () => useQuery({ queryKey: ["groups"], queryFn: () => get<Group[]>("/api/groups") });

function pct(used: number, cap: number) {
  return cap > 0 ? Math.round((used * 100) / cap) : 0;
}

export function Nodes() {
  const nodes = useNodes();
  return (
    <Page title="Nodes">
      <Card>
        <ErrorBox error={nodes.error} />
        {nodes.isLoading && <Loading />}
        {nodes.data && nodes.data.length === 0 && <Empty>No nodes yet. Create a join token below and start a node with it.</Empty>}
        {nodes.data && nodes.data.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Status</th>
                <th>Group</th>
                <th>Deployment</th>
                <th>Policy hash</th>
                <th>Flows</th>
                <th>Last seen</th>
              </tr>
            </thead>
            <tbody>
              {nodes.data.map((n) => (
                <tr key={n.id}>
                  <td>
                    <Link to={`/nodes/${n.id}`}>{n.name}</Link>
                  </td>
                  <td>
                    <OnlineBadge online={n.online} revoked={n.revoked} />
                    {n.drift && <span className="badge warn">drift</span>}
                  </td>
                  <td>{n.group_name ?? <span className="muted">—</span>}</td>
                  <td>
                    <StateBadge state={n.deploy_state} />
                  </td>
                  <td className="mono">{shortHash(n.active_hash)}</td>
                  <td className="num">
                    {n.flows_established + n.flows_half_open}
                    <span className="muted"> ({pct(n.flows_established, n.capacity_established)}%)</span>
                  </td>
                  <td>{fmtAgo(n.last_seen)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <Groups />
      <AdminOnly>
        <JoinTokens />
      </AdminOnly>
    </Page>
  );
}

function Groups() {
  const groups = useGroups();
  const [name, setName] = useState("");
  const create = useAction((n: string) => post("/api/groups", { name: n }), [["groups"]]);
  const remove = useAction((id: number) => del(`/api/groups/${id}`), [["groups"], ["nodes"]]);
  return (
    <Card title="Groups">
      <ErrorBox error={groups.error || create.error || remove.error} />
      {groups.data && groups.data.length === 0 && <Empty>No groups.</Empty>}
      <table className="compact">
        <tbody>
          {groups.data?.map((g) => (
            <tr key={g.id}>
              <td>{g.name}</td>
              <td className="muted">{g.nodes} nodes</td>
              <td className="right">
                <AdminOnly>
                  <ConfirmButton label="Delete" confirm={`Delete group ${g.name}?`} onConfirm={() => remove.mutate(g.id)} />
                </AdminOnly>
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <AdminOnly>
        <form
          className="inline"
          onSubmit={(e) => {
            e.preventDefault();
            create.mutate(name, { onSuccess: () => setName("") });
          }}
        >
          <input aria-label="New group name" placeholder="New group name" value={name} onChange={(e) => setName(e.target.value)} required />
          <button type="submit">Add group</button>
        </form>
      </AdminOnly>
    </Card>
  );
}

function JoinTokens() {
  const tokens = useQuery({ queryKey: ["tokens"], queryFn: () => get<JoinToken[]>("/api/join-tokens") });
  const groups = useGroups();
  const [desc, setDesc] = useState("");
  const [group, setGroup] = useState("");
  const [ttl, setTtl] = useState(24);
  const [shown, setShown] = useState<string | null>(null);
  const create = useAction(
    (b: object) => post<{ id: number; token: string }>("/api/join-tokens", b),
    [["tokens"]],
  );
  const remove = useAction((id: number) => del(`/api/join-tokens/${id}`), [["tokens"]]);
  const submit = (e: FormEvent) => {
    e.preventDefault();
    create.mutate(
      { description: desc, group_id: group ? Number(group) : null, ttl_hours: ttl },
      { onSuccess: (r) => setShown(r.token) },
    );
  };
  const state = (t: JoinToken) =>
    t.used_at ? "used" : new Date(t.expires_at).getTime() < Date.now() ? "expired" : "unused";
  return (
    <Card title="Join tokens">
      <p className="muted">
        A node enrolls once with a token: <code>rustynail-agent run --console HOST:8444 --join-token TOKEN</code>. Tokens work
        once and expire.
      </p>
      {shown && (
        <div className="notice" role="status">
          <strong>Copy this token now; it is not shown again.</strong>
          <code className="token" data-testid="new-token">{shown}</code>
          <button onClick={() => setShown(null)}>Done</button>
        </div>
      )}
      <ErrorBox error={tokens.error || create.error || remove.error} />
      <table className="compact">
        <thead>
          <tr>
            <th>Description</th>
            <th>Created</th>
            <th>Expires</th>
            <th>State</th>
            <th />
          </tr>
        </thead>
        <tbody>
          {tokens.data?.map((t) => (
            <tr key={t.id}>
              <td>{t.description || <span className="muted">—</span>}</td>
              <td>{fmtTime(t.created_at)}</td>
              <td>{fmtTime(t.expires_at)}</td>
              <td>
                {state(t)}
                {t.node_id && (
                  <>
                    {" "}
                    → <Link to={`/nodes/${t.node_id}`}>node</Link>
                  </>
                )}
              </td>
              <td className="right">
                {!t.used_at && <ConfirmButton label="Delete" confirm="Delete token?" onConfirm={() => remove.mutate(t.id)} />}
              </td>
            </tr>
          ))}
        </tbody>
      </table>
      <form className="inline" onSubmit={submit}>
        <input aria-label="Token description" placeholder="Description" value={desc} onChange={(e) => setDesc(e.target.value)} />
        <select aria-label="Group for the new node" value={group} onChange={(e) => setGroup(e.target.value)}>
          <option value="">No group</option>
          {groups.data?.map((g) => (
            <option key={g.id} value={g.id}>
              {g.name}
            </option>
          ))}
        </select>
        <label className="inline-label">
          Valid for
          <input type="number" min={1} max={720} value={ttl} onChange={(e) => setTtl(Number(e.target.value))} /> h
        </label>
        <button type="submit" className="primary">
          Create join token
        </button>
      </form>
    </Card>
  );
}

export function NodeDetail() {
  const { id } = useParams();
  const nav = useNavigate();
  const node = useQuery({
    queryKey: ["node", id],
    queryFn: () => get<Node>(`/api/nodes/${id}`),
    refetchInterval: 5000,
  });
  const groups = useGroups();
  const series = useQuery({
    queryKey: ["series", "node", id],
    queryFn: () => get<{ series: Record<string, [string, number][]> }>(`/api/stats/series?range=6h&node=${id}`),
    refetchInterval: 30000,
  });
  const update = useAction((b: object) => patch(`/api/nodes/${id}`, b), [["node", id!], ["nodes"]]);
  const revoke = useAction(() => post(`/api/nodes/${id}/revoke`), [["node", id!], ["nodes"]]);
  const remove = useAction(() => del(`/api/nodes/${id}`), [["nodes"]]);
  const [name, setName] = useState<string | null>(null);
  const n = node.data;
  if (node.isLoading) return <Loading />;
  if (!n) return <ErrorBox error={node.error} />;
  return (
    <Page
      title={n.name}
      actions={
        <AdminOnly>
          {!n.revoked && (
            <ConfirmButton
              label="Revoke"
              confirm="Revoke this node? It keeps its last policy but cannot reconnect."
              onConfirm={() => revoke.mutate(undefined)}
            />
          )}{" "}
          <ConfirmButton
            label="Delete"
            confirm="Delete this node and its history?"
            onConfirm={() => remove.mutate(undefined, { onSuccess: () => nav("/nodes") })}
          />
        </AdminOnly>
      }
    >
      <ErrorBox error={update.error || revoke.error || remove.error} />
      <div className="grid2">
        <Card title="Node">
          <dl className="kv">
            <dt>Status</dt>
            <dd>
              <OnlineBadge online={n.online} revoked={n.revoked} /> last seen {fmtAgo(n.last_seen)}
            </dd>
            <dt>Hostname</dt>
            <dd>{n.hostname || "—"}</dd>
            <dt>Node id</dt>
            <dd className="mono">{n.id}</dd>
            <dt>Agent</dt>
            <dd>{n.agent_version || "—"}</dd>
            <dt>Enrolled</dt>
            <dd>{fmtTime(n.enrolled_at)}</dd>
            <dt>Certificate until</dt>
            <dd>{fmtTime(n.cert_not_after)}</dd>
            <dt>Group</dt>
            <dd>
              <AdminOnly>
                <select
                  aria-label="Group"
                  value={n.group_id ?? ""}
                  onChange={(e) => update.mutate({ group_id: e.target.value ? Number(e.target.value) : null })}
                >
                  <option value="">No group</option>
                  {groups.data?.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                </select>
              </AdminOnly>
              <ReadOnly>{n.group_name ?? "—"}</ReadOnly>
            </dd>
          </dl>
          <AdminOnly>
            <form
              className="inline"
              onSubmit={(e) => {
                e.preventDefault();
                if (name) update.mutate({ name }, { onSuccess: () => setName(null) });
              }}
            >
              <input aria-label="Node name" value={name ?? n.name} onChange={(e) => setName(e.target.value)} />
              <button type="submit" disabled={!name || name === n.name}>
                Rename
              </button>
            </form>
          </AdminOnly>
        </Card>
        <Card title="Policy">
          <dl className="kv">
            <dt>Deployment</dt>
            <dd>
              <StateBadge state={n.deploy_state} />{" "}
              {n.deployment_id && <Link to={`/deployments/${n.deployment_id}`}>#{n.deployment_id}</Link>}
              {n.drift && <span className="badge warn">drift</span>}
            </dd>
            {n.deploy_error && (
              <>
                <dt>Error</dt>
                <dd className="bad-text">{n.deploy_error}</dd>
              </>
            )}
            <dt>Enforcing</dt>
            <dd>
              {n.active_version_id ? <Link to={`/versions/${n.active_version_id}`}>version id {n.active_version_id}</Link> : "—"}{" "}
              <span className="mono muted">{shortHash(n.active_hash)}</span>
            </dd>
            <dt>Deployed</dt>
            <dd>
              {n.desired_version_id ? <Link to={`/versions/${n.desired_version_id}`}>version id {n.desired_version_id}</Link> : "—"}{" "}
              <span className="mono muted">{shortHash(n.desired_hash)}</span>
            </dd>
            <dt>Flows</dt>
            <dd>
              {n.flows_established} established ({pct(n.flows_established, n.capacity_established)}%), {n.flows_half_open}{" "}
              half-open ({pct(n.flows_half_open, n.capacity_half_open)}%)
            </dd>
          </dl>
        </Card>
      </div>
      <Card title="Interfaces">
        <table className="compact">
          <thead>
            <tr>
              <th>Interface</th>
              <th>Zone</th>
              <th>Addresses</th>
            </tr>
          </thead>
          <tbody>
            {n.interfaces.map((i) => (
              <tr key={i.name}>
                <td>{i.name}</td>
                <td>{i.zone || <span className="muted">unknown</span>}</td>
                <td className="mono">{i.addrs.join(", ")}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
      <Card title="Traffic (6 h)">
        <TimeChart series={series.data?.series ?? {}} height={180} />
      </Card>
      <p>
        <Link to={`/events?node=${n.id}`}>Events from this node →</Link>
      </p>
    </Page>
  );
}
