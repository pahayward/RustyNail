// Shared building blocks: layout pieces, formatting, mutation helpers, chart.

import { useEffect, useRef, useState, type ReactNode } from "react";
import { useMutation, useQueryClient } from "@tanstack/react-query";
import uPlot from "uplot";
import "uplot/dist/uPlot.min.css";
import { ApiError } from "./api";
import { useAuth } from "./auth";

export function Page(props: { title: string; actions?: ReactNode; children: ReactNode }) {
  return (
    <section className="page">
      <header className="page-head">
        <h1>{props.title}</h1>
        <div className="page-actions">{props.actions}</div>
      </header>
      {props.children}
    </section>
  );
}

export function Card(props: { title?: string; children: ReactNode; className?: string }) {
  return (
    <div className={"card " + (props.className ?? "")}>
      {props.title && <h2>{props.title}</h2>}
      {props.children}
    </div>
  );
}

export function ErrorBox({ error }: { error: unknown }) {
  if (!error) return null;
  const msg = error instanceof ApiError ? error.message : String(error);
  return (
    <div className="error" role="alert">
      {msg}
    </div>
  );
}

export function Loading() {
  return <p className="muted">Loading…</p>;
}

export function Empty({ children }: { children: ReactNode }) {
  return <p className="muted empty">{children}</p>;
}

/** Renders children only for admins (the server enforces this regardless). */
export function AdminOnly({ children }: { children: ReactNode }) {
  const { isAdmin } = useAuth();
  return isAdmin ? <>{children}</> : null;
}

/** Renders children only for read-only users (in place of an admin control). */
export function ReadOnly({ children }: { children: ReactNode }) {
  const { isAdmin } = useAuth();
  return isAdmin ? null : <>{children}</>;
}

export function fmtTime(s: string | null | undefined): string {
  if (!s) return "—";
  const d = new Date(s);
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}

export function fmtAgo(s: string | null | undefined): string {
  if (!s) return "never";
  const secs = Math.round((Date.now() - new Date(s).getTime()) / 1000);
  if (secs < 60) return `${Math.max(secs, 0)} s ago`;
  if (secs < 3600) return `${Math.round(secs / 60)} min ago`;
  if (secs < 86400) return `${Math.round(secs / 3600)} h ago`;
  return `${Math.round(secs / 86400)} d ago`;
}

export function fmtNum(n: number | undefined): string {
  if (n === undefined) return "0";
  if (n >= 1e12) return (n / 1e12).toFixed(1) + " T";
  if (n >= 1e9) return (n / 1e9).toFixed(1) + " G";
  if (n >= 1e6) return (n / 1e6).toFixed(1) + " M";
  if (n >= 1e4) return (n / 1e3).toFixed(1) + " k";
  return n.toLocaleString();
}

export function shortHash(h: string | null | undefined): string {
  return h ? h.slice(0, 10) : "—";
}

const STATE_CLASS: Record<string, string> = {
  confirmed: "ok",
  applied: "info",
  sent: "info",
  pending: "info",
  failed: "bad",
  rolled_back: "bad",
  superseded: "muted",
  none: "muted",
};

export function StateBadge({ state }: { state: string }) {
  return <span className={"badge " + (STATE_CLASS[state] ?? "muted")}>{state.replace("_", " ")}</span>;
}

export function OnlineBadge({ online, revoked }: { online: boolean; revoked?: boolean }) {
  if (revoked) return <span className="badge bad">revoked</span>;
  return <span className={"badge " + (online ? "ok" : "warn")}>{online ? "online" : "offline"}</span>;
}

/** A mutation that invalidates the given query keys when it succeeds. */
export function useAction<V, R = unknown>(fn: (v: V) => Promise<R>, invalidate: string[][] = []) {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: fn,
    onSuccess: () => {
      for (const k of invalidate) qc.invalidateQueries({ queryKey: k });
    },
  });
}

/** Button that asks for confirmation inline before running a dangerous action. */
export function ConfirmButton(props: { label: string; confirm: string; onConfirm: () => void; disabled?: boolean }) {
  const [asking, setAsking] = useState(false);
  if (!asking)
    return (
      <button className="danger" disabled={props.disabled} onClick={() => setAsking(true)}>
        {props.label}
      </button>
    );
  return (
    <span className="confirm">
      {props.confirm}{" "}
      <button
        className="danger"
        onClick={() => {
          setAsking(false);
          props.onConfirm();
        }}
      >
        Yes
      </button>{" "}
      <button onClick={() => setAsking(false)}>No</button>
    </span>
  );
}

export function Field(props: { label: string; children: ReactNode; hint?: string }) {
  return (
    <label className="field">
      <span>{props.label}</span>
      {props.children}
      {props.hint && <small className="muted">{props.hint}</small>}
    </label>
  );
}

// ---------------------------------------------------------------- chart

function cssVar(name: string) {
  return getComputedStyle(document.documentElement).getPropertyValue(name).trim();
}

/** Time series (uPlot). `series` maps a label to [iso time, value] points. */
export function TimeChart(props: { series: Record<string, [string, number][]>; height?: number }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    const names = Object.keys(props.series);
    const times = new Set<number>();
    for (const n of names) for (const [t] of props.series[n]) times.add(Date.parse(t) / 1000);
    const xs = [...times].sort((a, b) => a - b);
    const idx = new Map(xs.map((t, i) => [t, i]));
    const ys = names.map((n) => {
      const arr: (number | null)[] = xs.map(() => 0);
      for (const [t, v] of props.series[n]) arr[idx.get(Date.parse(t) / 1000)!] = v;
      return arr;
    });
    const colors = [cssVar("--chart-1"), cssVar("--chart-2"), cssVar("--chart-3"), cssVar("--chart-4")];
    const axis = { stroke: cssVar("--muted"), grid: { stroke: cssVar("--grid"), width: 1 }, ticks: { show: false } };
    const plot = new uPlot(
      {
        width: el.clientWidth || 600,
        height: props.height ?? 220,
        legend: { show: true },
        cursor: { points: { size: 6 } },
        scales: { x: { time: true } },
        axes: [axis, { ...axis, size: 60, values: (_u, v) => v.map((x) => fmtNum(x)) }],
        series: [
          {},
          ...names.map((n, i) => ({
            label: n.replace(/_/g, " "),
            stroke: colors[i % colors.length],
            width: 2,
            points: { show: false },
          })),
        ],
      },
      [xs, ...ys] as uPlot.AlignedData,
      el,
    );
    const ro = new ResizeObserver(() => plot.setSize({ width: el.clientWidth, height: props.height ?? 220 }));
    ro.observe(el);
    return () => {
      ro.disconnect();
      plot.destroy();
    };
  }, [props.series, props.height]);
  const empty = Object.values(props.series).every((s) => s.length === 0);
  return (
    <div className="chart">
      {empty && <Empty>No data in this range yet.</Empty>}
      <div ref={ref} hidden={empty} />
    </div>
  );
}
