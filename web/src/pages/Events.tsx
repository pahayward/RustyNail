import { useState, type FormEvent } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Link, useSearchParams } from "react-router";
import { get, type EventRow, type Node } from "../api";
import { Card, Empty, ErrorBox, Field, fmtTime, Loading, Page } from "../ui";

const FIELDS = ["node", "kind", "addr", "port", "rule", "reason"] as const;
type Filters = Record<(typeof FIELDS)[number], string>;

export default function Events() {
  const [params, setParams] = useSearchParams();
  const applied: Filters = Object.fromEntries(FIELDS.map((k) => [k, params.get(k) ?? ""])) as Filters;
  const [form, setForm] = useState<Filters>(applied);
  const nodes = useQuery({ queryKey: ["nodes"], queryFn: () => get<Node[]>("/api/nodes") });
  const names = new Map((nodes.data ?? []).map((n) => [n.id, n.name]));

  const qs = (before?: number) => {
    const p = new URLSearchParams();
    for (const k of FIELDS) if (applied[k]) p.set(k, applied[k]);
    p.set("since", new Date(Date.now() - 7 * 86400e3).toISOString());
    p.set("limit", "100");
    if (before) p.set("before_id", String(before));
    return p.toString();
  };
  const events = useInfiniteQuery({
    queryKey: ["events", applied],
    queryFn: ({ pageParam }) => get<{ events: EventRow[] }>(`/api/events?${qs(pageParam || undefined)}`),
    initialPageParam: 0,
    getNextPageParam: (last) => (last.events.length === 100 ? last.events[last.events.length - 1].id : undefined),
  });

  const submit = (e: FormEvent) => {
    e.preventDefault();
    const p = new URLSearchParams();
    for (const k of FIELDS) if (form[k].trim()) p.set(k, form[k].trim());
    setParams(p);
  };
  const set = (k: keyof Filters) => (e: React.ChangeEvent<HTMLInputElement | HTMLSelectElement>) =>
    setForm({ ...form, [k]: e.target.value });
  const rows = events.data?.pages.flatMap((p) => p.events) ?? [];

  return (
    <Page title="Events">
      <Card>
        <form className="filters" onSubmit={submit}>
          <Field label="Node">
            <select value={form.node} onChange={set("node")}>
              <option value="">All nodes</option>
              {nodes.data?.map((n) => (
                <option key={n.id} value={n.id}>
                  {n.name}
                </option>
              ))}
            </select>
          </Field>
          <Field label="Kind">
            <select value={form.kind} onChange={set("kind")}>
              <option value="">Any</option>
              <option value="drop">drop</option>
              <option value="reject">reject</option>
            </select>
          </Field>
          <Field label="Address or network">
            <input aria-label="Address or network" value={form.addr} onChange={set("addr")} placeholder="10.0.0.5 or 10.0.0.0/24" />
          </Field>
          <Field label="Port">
            <input value={form.port} onChange={set("port")} inputMode="numeric" />
          </Field>
          <Field label="Rule id">
            <input value={form.rule} onChange={set("rule")} inputMode="numeric" />
          </Field>
          <Field label="Reason">
            <input value={form.reason} onChange={set("reason")} placeholder="blocked_default_deny" />
          </Field>
          <button type="submit" className="primary">
            Search
          </button>
        </form>
      </Card>
      <Card>
        <ErrorBox error={events.error} />
        {events.isLoading && <Loading />}
        {events.data && rows.length === 0 && <Empty>No events match (last 7 days).</Empty>}
        {rows.length > 0 && (
          <table className="events">
            <thead>
              <tr>
                <th>Time</th>
                <th>Node</th>
                <th>Kind</th>
                <th>Reason</th>
                <th>Rule</th>
                <th>Interface</th>
                <th>Source</th>
                <th>Destination</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((e) => (
                <tr key={e.id}>
                  <td>{fmtTime(e.ts)}</td>
                  <td>
                    <Link to={`/nodes/${e.node_id}`}>{names.get(e.node_id) ?? e.node_id.slice(0, 8)}</Link>
                  </td>
                  <td>
                    <span className={"badge " + (e.kind === "reject" ? "warn" : "bad")}>{e.kind}</span>
                  </td>
                  <td>{e.reason.replace("blocked_", "").replace(/_/g, " ")}</td>
                  <td className="num">{e.rule_id || "—"}</td>
                  <td>{e.ifname}</td>
                  <td className="mono">
                    {e.src}
                    {e.sport ? `:${e.sport}` : ""}
                  </td>
                  <td className="mono">
                    {e.proto} {e.dst}
                    {e.dport ? `:${e.dport}` : ""}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {events.hasNextPage && (
          <button onClick={() => events.fetchNextPage()} disabled={events.isFetchingNextPage}>
            Load older events
          </button>
        )}
      </Card>
    </Page>
  );
}
