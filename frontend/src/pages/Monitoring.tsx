import { useEffect, useState } from "react";
import { Dialog, Heading, Input, Label, Modal, NumberField, TextField } from "react-aria-components";
import { ApiError, api } from "../api";
import { Badge, Button, Card, DefList, Empty, ErrorBox, Loading, Mono, Notice, PageHeader } from "../components/ui";
import { fmtTime, useApi } from "../lib";
import type { MonitorState, MonitoringStatus } from "../types";

const STATE_INFO: Record<MonitorState, { label: string; tone: string; help: string }> = {
  unknown: { label: "Not checked yet", tone: "neutral", help: "No check has run yet." },
  reachable: { label: "Reachable", tone: "ok", help: "Answered the last check." },
  not_responding: { label: "Not responding", tone: "warn", help: "Missed the last check. One miss is not proof it is offline." },
  unreachable: { label: "Unreachable", tone: "bad", help: "Missed several checks in a row. It may be off, asleep, moved, or blocked." },
  identity_mismatch: {
    label: "Different device at this IP",
    tone: "warn",
    help: "A device with a different MAC answered. The IP was probably reassigned. Run a scan to update.",
  },
  skipped_out_of_scope: { label: "Skipped: outside scope", tone: "neutral", help: "Its IP is no longer inside an approved scope." },
  skipped_no_ip: { label: "Skipped: no IP", tone: "neutral", help: "No known IP address." },
};

export function MonitoringPage() {
  const mon = useApi(() => api.monitoring(), [], 5000);
  const [error, setError] = useState<ApiError>();
  const [enableOpen, setEnableOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [checkMsg, setCheckMsg] = useState<string>();
  const [interval, setInterval_] = useState(300);
  const [threshold, setThreshold] = useState(3);
  const m = mon.data;

  // Reset the form only when the saved values change, not on every 5-second poll.
  const savedInterval = m?.interval_seconds;
  const savedThreshold = m?.failure_threshold;
  useEffect(() => {
    if (savedInterval) setInterval_(savedInterval);
    if (savedThreshold) setThreshold(savedThreshold);
  }, [savedInterval, savedThreshold]);

  async function act(fn: () => Promise<MonitoringStatus>) {
    setBusy(true);
    setError(undefined);
    try {
      const r = await fn();
      if (r.check_result) setCheckMsg(`${r.check_result.message} ${r.check_result.ran ? `${r.check_result.reachable} of ${r.check_result.checked} answered.` : ""}`);
      mon.reload();
    } catch (e) {
      setError(e as ApiError);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <PageHeader
        title="Monitoring"
        intro="Optional reachability checks for devices you choose. Off by default, and paused every time SPECTR starts."
      />
      <ErrorBox error={mon.error} />
      {!m && !mon.error && <Loading />}
      {m && (
        <>
          {m.paused_reason && <Notice tone="warn">{m.paused_reason}</Notice>}
          <div className="grid-2">
            <Card
              title={
                <>
                  Scheduled checks <Badge tone={m.enabled ? "ok" : "neutral"}>{m.enabled ? "on" : "off"}</Badge>
                </>
              }
            >
              <p className="muted small">
                Each check sends Nmap host-discovery probes to the monitored devices only, and never while a scan is running.
                Devices outside an approved scope are skipped.
              </p>
              <div className="form form-row">
                <NumberField value={interval / 60} onChange={(v) => setInterval_(Math.round((v || 1) * 60))} minValue={1} maxValue={1440}>
                  <Label>Every (minutes)</Label>
                  <Input />
                </NumberField>
                <NumberField value={threshold} onChange={(v) => setThreshold(v || 1)} minValue={1} maxValue={20}>
                  <Label>"Unreachable" after missed checks</Label>
                  <Input />
                </NumberField>
              </div>
              <div className="button-row">
                {m.enabled ? (
                  <Button variant="danger" isDisabled={busy} onPress={() => act(() => api.setMonitoring({ enabled: false, interval_seconds: interval, failure_threshold: threshold }))}>
                    Pause checks
                  </Button>
                ) : (
                  <Button variant="primary" isDisabled={busy || m.targets.length === 0} onPress={() => setEnableOpen(true)}>
                    Turn on checks…
                  </Button>
                )}
                <Button
                  isDisabled={busy || (interval === m.interval_seconds && threshold === m.failure_threshold)}
                  onPress={() => act(() => api.setMonitoring({ enabled: m.enabled, interval_seconds: interval, failure_threshold: threshold }))}
                >
                  Save settings
                </Button>
                <Button isDisabled={busy || m.targets.length === 0} onPress={() => act(() => api.checkNow())}>
                  Check now
                </Button>
              </div>
              <ErrorBox error={error} />
              {checkMsg && <p role="status" className="small">{checkMsg}</p>}
            </Card>
            <Card title="Last check">
              {m.last_cycle ? (
                <DefList
                  items={[
                    ["When", fmtTime(m.last_cycle.at)],
                    ["Result", m.last_cycle.message],
                    ["Answered", m.last_cycle.ran ? `${m.last_cycle.reachable} of ${m.last_cycle.checked}` : "—"],
                    ["Next scheduled", m.enabled ? fmtTime(m.next_check_at) : "Not scheduled"],
                  ]}
                />
              ) : (
                <p className="muted">No checks since SPECTR started.</p>
              )}
              <p className="muted small">
                Limits: up to {m.limits.max_targets} devices, at most one check per minute.
              </p>
            </Card>
          </div>

          <Card title={`Monitored devices (${m.targets.length})`}>
            {m.targets.length === 0 ? (
              <Empty title="No devices are monitored">
                Open a device on the <a href="#/devices">Devices</a> page and choose “Monitor this device”.
              </Empty>
            ) : (
              <div className="table-wrap">
                <table>
                  <thead>
                    <tr>
                      <th scope="col">Device</th>
                      <th scope="col">IP</th>
                      <th scope="col">State</th>
                      <th scope="col">Missed in a row</th>
                      <th scope="col">Response</th>
                      <th scope="col">Last checked</th>
                      <th scope="col"><span className="sr-only">Actions</span></th>
                    </tr>
                  </thead>
                  <tbody>
                    {m.targets.map((t) => {
                      const info = STATE_INFO[t.state] ?? STATE_INFO.unknown;
                      return (
                        <tr key={t.device_id}>
                          <td>
                            <a href={`#/devices/${t.device_id}`}>{t.label}</a>
                            {t.identity_basis !== "mac" && <Badge tone="warn">identity unconfirmed</Badge>}
                          </td>
                          <td><Mono>{t.ip ?? "—"}</Mono>{!t.in_scope && <Badge>out of scope</Badge>}</td>
                          <td>
                            <Badge tone={info.tone}>{info.label}</Badge>
                            <div className="muted small">{info.help}</div>
                          </td>
                          <td>{t.consecutive_failures}</td>
                          <td>{t.last_rtt_ms !== null ? `${t.last_rtt_ms} ms` : "—"}</td>
                          <td>{fmtTime(t.last_checked_at)}</td>
                          <td>
                            <Button aria-label={`Stop monitoring ${t.label}`} onPress={() => act(() => api.removeMonitorTarget(t.device_id))}>
                              Remove
                            </Button>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </Card>
          {enableOpen && (
            <EnableDialog
              status={m}
              interval={interval}
              threshold={threshold}
              onClose={() => setEnableOpen(false)}
              onDone={() => {
                setEnableOpen(false);
                mon.reload();
              }}
            />
          )}
        </>
      )}
    </>
  );
}

function EnableDialog({
  status,
  interval,
  threshold,
  onClose,
  onDone,
}: {
  status: MonitoringStatus;
  interval: number;
  threshold: number;
  onClose: () => void;
  onDone: () => void;
}) {
  const [typed, setTyped] = useState("");
  const [operator, setOperator] = useState("");
  const [error, setError] = useState<ApiError>();
  const n = status.targets.filter((t) => t.in_scope).length;
  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog">
        <Heading slot="title">Turn on scheduled checks?</Heading>
        <p>
          Every {Math.round(interval / 60)} minute(s), SPECTR will send host-discovery probes to {n} device(s). Checks pause
          automatically when SPECTR restarts.
        </p>
        <TextField value={typed} onChange={setTyped} autoFocus>
          <Label>Type {status.enable_phrase} to confirm</Label>
          <Input autoComplete="off" />
        </TextField>
        <TextField value={operator} onChange={setOperator} maxLength={80}>
          <Label>Your name (recorded in the audit log)</Label>
          <Input />
        </TextField>
        <ErrorBox error={error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button
            variant="primary"
            isDisabled={typed !== status.enable_phrase}
            onPress={async () => {
              try {
                await api.setMonitoring({
                  enabled: true, interval_seconds: interval, failure_threshold: threshold, confirm: typed, operator_label: operator || undefined,
                });
                onDone();
              } catch (e) {
                setError(e as ApiError);
              }
            }}
          >
            Turn on
          </Button>
        </div>
      </Dialog>
    </Modal>
  );
}
