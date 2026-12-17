import { useState } from "react";
import { CartesianGrid, Line, LineChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { api } from "../api";
import { fmtTime, useApi } from "../lib";
import type { MetricPoint } from "../types";
import { ErrorBox, Loading } from "./ui";

const RANGES = [
  { hours: 6, label: "6 h" },
  { hours: 24, label: "24 h" },
  { hours: 24 * 7, label: "7 days" },
  { hours: 24 * 30, label: "30 days" },
];

const tick = (hours: number) => (v: number) =>
  new Date(v).toLocaleString(undefined, hours > 48 ? { month: "short", day: "numeric" } : { hour: "2-digit", minute: "2-digit" });

/**
 * Two separate charts (never a dual axis): response time as a line, and
 * reachability as a strip where answered checks are tall bars and missed
 * checks are short stubs, so the state never depends on colour alone.
 */
export function ReachabilityCharts({ deviceId }: { deviceId: number }) {
  const [hours, setHours] = useState(24);
  const m = useApi(() => api.deviceMetrics(deviceId, hours), [deviceId, hours], 30000);

  return (
    <section aria-label="Reachability history" className="charts">
      <div className="range-row" role="group" aria-label="Time range">
        {RANGES.map((r) => (
          <button
            key={r.hours}
            type="button"
            className="chip"
            aria-pressed={hours === r.hours}
            onClick={() => setHours(r.hours)}
          >
            {r.label}
          </button>
        ))}
      </div>
      <ErrorBox error={m.error} />
      {!m.data && !m.error && <Loading />}
      {m.data && m.data.points.length === 0 && (
        <p className="muted">No monitoring checks in this period.</p>
      )}
      {m.data && m.data.points.length > 0 && <ChartsBody points={m.data.points} hours={hours} />}
    </section>
  );
}

function ChartsBody({ points, hours }: { points: MetricPoint[]; hours: number }) {
  const data = points.map((p) => ({ t: new Date(p.at).getTime(), rtt: p.rtt_ms, ok: p.reachable }));
  const checks = data.filter((d) => d.ok !== null);
  const answered = checks.filter((d) => d.ok === 1).length;
  const rtts = data.filter((d) => d.rtt !== null).map((d) => d.rtt!) ;
  const median = rtts.length ? [...rtts].sort((a, b) => a - b)[Math.floor(rtts.length / 2)]! : null;

  return (
    <>
      <h3>Reachability</h3>
      <p className="chart-summary">
        Answered <strong>{answered}</strong> of {checks.length} checks. A missed check does not mean the device is offline.
      </p>
      <ReachStrip checks={checks} />

      <h3>Response time (ms)</h3>
      {rtts.length === 0 ? (
        <p className="muted">No response times recorded.</p>
      ) : (
        <>
          <p className="chart-summary">Median {median} ms over {rtts.length} answered checks.</p>
          <div className="chart-box" style={{ height: 200 }}>
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data} margin={{ top: 8, right: 12, bottom: 0, left: 0 }}>
                <CartesianGrid vertical={false} stroke="var(--grid)" />
                <XAxis
                  dataKey="t"
                  type="number"
                  scale="time"
                  domain={["dataMin", "dataMax"]}
                  tickFormatter={tick(hours)}
                  stroke="var(--muted)"
                  tick={{ fill: "var(--muted)", fontSize: 12 }}
                  tickLine={false}
                  axisLine={{ stroke: "var(--border)" }}
                  minTickGap={40}
                />
                <YAxis
                  width={44}
                  tick={{ fill: "var(--muted)", fontSize: 12 }}
                  tickLine={false}
                  axisLine={false}
                  allowDecimals
                />
                <Tooltip
                  cursor={{ stroke: "var(--muted)", strokeDasharray: "3 3" }}
                  contentStyle={{ background: "var(--surface)", border: "1px solid var(--border)", borderRadius: 6, color: "var(--text)" }}
                  labelFormatter={(v) => new Date(Number(v)).toLocaleString()}
                  formatter={(v) => [v === null || v === undefined ? "no answer" : `${v} ms`, "Response time"]}
                />
                <Line
                  type="monotone"
                  dataKey="rtt"
                  stroke="var(--chart-1)"
                  strokeWidth={2}
                  dot={false}
                  activeDot={{ r: 5, stroke: "var(--surface)", strokeWidth: 2 }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </>
      )}

      <details className="table-view">
        <summary>Show as table</summary>
        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th scope="col">Checked</th>
                <th scope="col">Result</th>
                <th scope="col">Response time</th>
              </tr>
            </thead>
            <tbody>
              {[...data].reverse().slice(0, 200).map((d) => (
                <tr key={d.t}>
                  <td>{fmtTime(new Date(d.t).toISOString())}</td>
                  <td>{d.ok === 1 ? "Answered" : d.ok === 0 ? "No answer" : "—"}</td>
                  <td>{d.rtt !== null ? `${d.rtt} ms` : "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    </>
  );
}

function ReachStrip({ checks }: { checks: { t: number; ok: number | null; rtt: number | null }[] }) {
  const n = checks.length;
  const w = 6;
  const gap = 2;
  const width = Math.max(n * (w + gap), 1);
  return (
    <div className="strip-wrap">
      <svg className="strip" viewBox={`0 0 ${width} 32`} preserveAspectRatio="none" role="img"
        aria-label={`${checks.filter((c) => c.ok === 1).length} answered and ${checks.filter((c) => c.ok === 0).length} missed checks`}>
        {checks.map((c, i) => {
          const ok = c.ok === 1;
          return (
            <rect
              key={c.t}
              x={i * (w + gap)}
              y={ok ? 0 : 22}
              width={w}
              height={ok ? 32 : 10}
              rx={2}
              className={ok ? "strip-ok" : "strip-miss"}
            >
              <title>{`${new Date(c.t).toLocaleString()}: ${ok ? `answered${c.rtt !== null ? `, ${c.rtt} ms` : ""}` : "no answer"}`}</title>
            </rect>
          );
        })}
      </svg>
      <div className="strip-legend">
        <span><i className="key key-ok" /> Answered (tall)</span>
        <span><i className="key key-miss" /> No answer (short)</span>
      </div>
    </div>
  );
}
