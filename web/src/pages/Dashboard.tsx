import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import { get, type Alert, type RuleHit, type Series, type Summary, type TopBlocked } from "../api";
import { Card, Empty, ErrorBox, fmtNum, Loading, Page, TimeChart } from "../ui";

const RANGES = ["1h", "6h", "24h", "7d", "30d"];

function alertText(a: Alert): string {
  switch (a.kind) {
    case "offline":
      return "is offline";
    case "flow_table":
      return `flow table ${a.established_percent}% established / ${a.half_open_percent}% half-open`;
    case "deploy_failed":
      return `could not apply its deployment: ${a.error}`;
    case "deploy_rolled_back":
      return `rolled back its deployment: ${a.error}`;
    case "drift":
      return "enforces a different policy from the one deployed to it";
    case "certificate_expiring":
      return "certificate expires soon";
    default:
      return a.kind;
  }
}

export default function Dashboard() {
  const [range, setRange] = useState("24h");
  const summary = useQuery({
    queryKey: ["summary", range],
    queryFn: () => get<Summary>(`/api/stats/summary?range=${range}`),
    refetchInterval: 15000,
  });
  const series = useQuery({
    queryKey: ["series", range],
    queryFn: () => get<Series>(`/api/stats/series?range=${range}&names=rx_packets,forwarded_packets,blocked`),
    refetchInterval: 30000,
  });
  const alerts = useQuery({
    queryKey: ["alerts"],
    queryFn: () => get<{ alerts: Alert[] }>("/api/alerts"),
    refetchInterval: 15000,
  });
  const rules = useQuery({
    queryKey: ["rules", range],
    queryFn: () => get<{ rules: RuleHit[] }>(`/api/stats/rules?range=${range}`),
  });
  const top = useQuery({
    queryKey: ["top", range],
    queryFn: () => get<TopBlocked>(`/api/stats/top-blocked?range=${range}`),
  });
  const c = summary.data?.counters ?? {};

  return (
    <Page
      title="Dashboard"
      actions={
        <div className="segmented" role="group" aria-label="Time range">
          {RANGES.map((r) => (
            <button key={r} className={r === range ? "on" : ""} onClick={() => setRange(r)}>
              {r}
            </button>
          ))}
        </div>
      }
    >
      <ErrorBox error={summary.error} />
      <div className="tiles">
        <Tile label="Nodes online" value={summary.data ? `${summary.data.nodes.online} / ${summary.data.nodes.total - summary.data.nodes.revoked}` : "…"} />
        <Tile label="Ingress packets" value={fmtNum(c.rx_packets)} />
        <Tile label="Forwarded packets" value={fmtNum(c.forwarded_packets)} />
        <Tile label="Blocked" value={fmtNum(summary.data?.blocked_total)} tone="bad" />
        <Tile label="New flows" value={fmtNum(c.new_flows)} />
      </div>

      <Card title="Traffic">
        {series.isLoading ? <Loading /> : <TimeChart series={series.data?.series ?? {}} />}
        <ErrorBox error={series.error} />
      </Card>

      <div className="grid2">
        <Card title="Alerts">
          <ErrorBox error={alerts.error} />
          {alerts.data && alerts.data.alerts.length === 0 && <Empty>No alerts.</Empty>}
          <ul className="alerts">
            {alerts.data?.alerts.map((a, i) => (
              <li key={i} className={"alert-" + a.kind}>
                <Link to={`/nodes/${a.node_id}`}>{a.node}</Link> {alertText(a)}
              </li>
            ))}
          </ul>
        </Card>
        <Card title="Blocked by reason">
          <table className="compact">
            <tbody>
              {Object.entries(c)
                .filter(([k, v]) => k.startsWith("blocked_") && v > 0)
                .sort((a, b) => b[1] - a[1])
                .map(([k, v]) => (
                  <tr key={k}>
                    <td>{k.replace("blocked_", "").replace(/_/g, " ")}</td>
                    <td className="num">{fmtNum(v)}</td>
                  </tr>
                ))}
            </tbody>
          </table>
          {summary.data && summary.data.blocked_total === 0 && <Empty>Nothing blocked in this range.</Empty>}
        </Card>
      </div>

      <div className="grid2">
        <Card title="Rule hits">
          {rules.data && rules.data.rules.length === 0 && <Empty>No rule hits in this range.</Empty>}
          <table className="compact">
            <tbody>
              {rules.data?.rules.slice(0, 15).map((r) => (
                <tr key={r.rule_id}>
                  <td>{r.name ?? `rule ${r.rule_id}`}</td>
                  <td className="muted">{r.rule_id}</td>
                  <td className="num">{fmtNum(r.hits)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
        <Card title="Top blocked sources">
          {top.data && top.data.sources.length === 0 && <Empty>No blocked connections recorded.</Empty>}
          <table className="compact">
            <tbody>
              {top.data?.sources.map((s) => (
                <tr key={s.src}>
                  <td>
                    <Link to={`/events?addr=${encodeURIComponent(s.src)}`}>{s.src}</Link>
                  </td>
                  <td className="num">{fmtNum(s.count)}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {top.data && top.data.ports.length > 0 && (
            <>
              <h3>Top blocked ports</h3>
              <table className="compact">
                <tbody>
                  {top.data.ports.map((p) => (
                    <tr key={p.proto + p.dport}>
                      <td>
                        {p.proto}/{p.dport}
                      </td>
                      <td className="num">{fmtNum(p.count)}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </>
          )}
        </Card>
      </div>
    </Page>
  );
}

function Tile(props: { label: string; value: string; tone?: string }) {
  return (
    <div className={"tile " + (props.tone ?? "")}>
      <div className="tile-label">{props.label}</div>
      <div className="tile-value">{props.value}</div>
    </div>
  );
}
