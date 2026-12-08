import { useState } from "react";
import { useInfiniteQuery } from "@tanstack/react-query";
import { get, type AuditRow } from "../api";
import { Card, Empty, ErrorBox, fmtTime, Loading, Page } from "../ui";

export default function Audit() {
  const [action, setAction] = useState("");
  const [applied, setApplied] = useState("");
  const q = useInfiniteQuery({
    queryKey: ["audit", applied],
    queryFn: ({ pageParam }) => {
      const p = new URLSearchParams({ limit: "100" });
      if (applied) p.set("action", applied);
      if (pageParam) p.set("before_id", String(pageParam));
      return get<{ entries: AuditRow[] }>(`/api/audit?${p}`);
    },
    initialPageParam: 0,
    getNextPageParam: (last) => (last.entries.length === 100 ? last.entries[last.entries.length - 1].id : undefined),
  });
  const rows = q.data?.pages.flatMap((p) => p.entries) ?? [];
  return (
    <Page title="Audit log">
      <Card>
        <form
          className="inline"
          onSubmit={(e) => {
            e.preventDefault();
            setApplied(action.trim());
          }}
        >
          <input aria-label="Action prefix" placeholder="Action prefix, e.g. policy. or login" value={action} onChange={(e) => setAction(e.target.value)} />
          <button type="submit">Filter</button>
        </form>
        <p className="muted">Entries cannot be changed or deleted, even in the database.</p>
        <ErrorBox error={q.error} />
        {q.isLoading && <Loading />}
        {q.data && rows.length === 0 && <Empty>No entries.</Empty>}
        {rows.length > 0 && (
          <table className="audit">
            <thead>
              <tr>
                <th>Time</th>
                <th>Who</th>
                <th>From</th>
                <th>Action</th>
                <th>Target</th>
                <th>Result</th>
                <th>Detail</th>
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.id}>
                  <td>{fmtTime(r.at)}</td>
                  <td>{r.username ?? "—"}</td>
                  <td className="mono">{r.ip ?? ""}</td>
                  <td>{r.action}</td>
                  <td className="mono">{r.target ?? ""}</td>
                  <td>{r.success ? <span className="badge ok">ok</span> : <span className="badge bad">failed</span>}</td>
                  <td className="mono detail">{Object.keys(r.detail).length ? JSON.stringify(r.detail) : ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
        {q.hasNextPage && (
          <button onClick={() => q.fetchNextPage()} disabled={q.isFetchingNextPage}>
            Load older entries
          </button>
        )}
      </Card>
    </Page>
  );
}
