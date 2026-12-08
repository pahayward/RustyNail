import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import { get, type Deployment, type DeploymentNode } from "../api";
import { Card, Empty, ErrorBox, fmtTime, Loading, OnlineBadge, Page, StateBadge } from "../ui";

function target(d: Deployment) {
  if (d.target_kind === "all") return "all nodes";
  return `${d.target_kind} ${d.target_id}`;
}

export function Deployments() {
  const list = useQuery({
    queryKey: ["deployments"],
    queryFn: () => get<Deployment[]>("/api/deployments"),
    refetchInterval: 10000,
  });
  return (
    <Page title="Deployments">
      <Card>
        <ErrorBox error={list.error} />
        {list.isLoading && <Loading />}
        {list.data && list.data.length === 0 && (
          <Empty>Nothing deployed yet. Publish a policy version, then deploy it from the version page.</Empty>
        )}
        {list.data && list.data.length > 0 && (
          <table>
            <thead>
              <tr>
                <th>#</th>
                <th>When</th>
                <th>Policy</th>
                <th>Target</th>
                <th>Nodes</th>
                <th>By</th>
              </tr>
            </thead>
            <tbody>
              {list.data.map((d) => (
                <tr key={d.id}>
                  <td>
                    <Link to={`/deployments/${d.id}`}>#{d.id}</Link>
                  </td>
                  <td>{fmtTime(d.created_at)}</td>
                  <td>
                    <Link to={`/versions/${d.version_id}`}>
                      {d.policy_name} v{d.version_number}
                    </Link>
                  </td>
                  <td>{target(d)}</td>
                  <td className="num">{d.node_ids.length}</td>
                  <td>{d.created_by ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </Page>
  );
}

export function DeploymentDetail() {
  const { id } = useParams();
  const q = useQuery({
    queryKey: ["deployment", id],
    queryFn: () => get<{ deployment: Deployment; nodes: DeploymentNode[] }>(`/api/deployments/${id}`),
    refetchInterval: 3000,
  });
  if (q.isLoading) return <Loading />;
  if (!q.data) return <ErrorBox error={q.error} />;
  const d = q.data.deployment;
  return (
    <Page title={`Deployment #${d.id}`}>
      <p>
        <Link to={`/versions/${d.version_id}`}>
          {d.policy_name} v{d.version_number}
        </Link>{" "}
        to {target(d)} · {fmtTime(d.created_at)} by {d.created_by ?? "—"} · confirm within {d.confirm_timeout_secs} s
      </p>
      <Card title="Nodes">
        <table>
          <thead>
            <tr>
              <th>Node</th>
              <th>Connection</th>
              <th>State</th>
              <th>Updated</th>
              <th>Error</th>
            </tr>
          </thead>
          <tbody>
            {q.data.nodes.map((n) => (
              <tr key={n.node_id}>
                <td>
                  <Link to={`/nodes/${n.node_id}`}>{n.name}</Link>
                </td>
                <td>
                  <OnlineBadge online={n.online} />
                </td>
                <td data-testid={`deploy-state-${n.name}`}>
                  <StateBadge state={n.state} />
                </td>
                <td>{fmtTime(n.updated_at)}</td>
                <td className="bad-text">{n.error}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </Page>
  );
}
