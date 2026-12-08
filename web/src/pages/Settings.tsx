import { useEffect, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { get, put, type Settings } from "../api";
import { Card, ErrorBox, Field, Loading, Page, useAction } from "../ui";

const LABELS: [keyof Settings, string, string][] = [
  ["retention_metrics_1m_days", "Keep per-minute statistics (days)", "1–60"],
  ["retention_metrics_1h_days", "Keep hourly statistics (days)", "1–3650"],
  ["retention_events_days", "Keep events (days)", "1–365"],
  ["default_confirm_timeout_secs", "Default confirm timeout for deployments (seconds)", "10–3600"],
  ["flow_alert_percent", "Alert when a flow table is this full (percent)", "1–100"],
];

export default function SettingsPage() {
  const q = useQuery({ queryKey: ["settings"], queryFn: () => get<Settings>("/api/settings") });
  const [s, setS] = useState<Settings | null>(null);
  const save = useAction((v: Settings) => put<Settings>("/api/settings", v), [["settings"]]);
  useEffect(() => {
    if (q.data) setS(q.data);
  }, [q.data]);
  if (q.isLoading || !s) return <Loading />;
  return (
    <Page title="Settings">
      <Card>
        <form
          className="stack narrow"
          onSubmit={(e) => {
            e.preventDefault();
            save.mutate(s);
          }}
        >
          {LABELS.map(([k, label, hint]) => (
            <Field key={k} label={label} hint={hint}>
              <input type="number" value={s[k]} onChange={(e) => setS({ ...s, [k]: Number(e.target.value) })} />
            </Field>
          ))}
          <ErrorBox error={q.error || save.error} />
          {save.isSuccess && <p className="ok-text">Saved.</p>}
          <button type="submit" className="primary">
            Save settings
          </button>
        </form>
      </Card>
    </Page>
  );
}
