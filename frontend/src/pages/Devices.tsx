import { useState } from "react";
import { Dialog, Heading, Input, Label, Modal, SearchField, TextField } from "react-aria-components";
import { ApiError, api } from "../api";
import { QuickDiscover } from "../components/QuickDiscover";
import { ReachabilityCharts } from "../components/ReachabilityCharts";
import { Badge, Button, Card, DefList, Empty, ErrorBox, Loading, Mono, PageHeader } from "../components/ui";
import { CLASS_LABELS, DEVICE_TYPE_ORDER, IDENTITY_LABELS, fmtTime, navigate, pct, useApi } from "../lib";
import type { Device, DeviceChange, DeviceDetail } from "../types";

export function ChangeText({ change: c }: { change: DeviceChange }) {
  switch (c.change_type) {
    case "first_seen":
      return <>First seen at <Mono>{c.new_value}</Mono></>;
    case "ip_changed":
      return <>IP changed <Mono>{c.old_value}</Mono> → <Mono>{c.new_value}</Mono></>;
    case "hostname_changed":
      return <>Hostname changed “{c.old_value}” → “{c.new_value}”</>;
    case "vendor_changed":
      return <>Vendor changed “{c.old_value}” → “{c.new_value}”</>;
    case "merged":
      return <>Merged with {c.old_value}</>;
    default:
      return <>{c.change_type}</>;
  }
}

function DeviceActions({ device, onChange }: { device: DeviceDetail; onChange: () => void }) {
  const [error, setError] = useState<ApiError>();
  const [dialog, setDialog] = useState<"merge" | "delete" | null>(null);
  async function toggleMonitor() {
    setError(undefined);
    try {
      if (device.monitored) await api.removeMonitorTarget(device.id);
      else await api.addMonitorTarget(device.id);
      onChange();
    } catch (e) {
      setError(e as ApiError);
    }
  }
  return (
    <div className="action-bar">
      <Button onPress={toggleMonitor}>{device.monitored ? "Stop monitoring" : "Monitor this device"}</Button>
      <Button onPress={() => setDialog("merge")}>Merge…</Button>
      <Button variant="danger" onPress={() => setDialog("delete")}>Delete…</Button>
      <ErrorBox error={error} />
      {dialog === "merge" && <MergeDialog device={device} onClose={() => setDialog(null)} />}
      {dialog === "delete" && <DeleteDialog device={device} onClose={() => setDialog(null)} />}
    </div>
  );
}

function TypeLabel({ device: d }: { device: Device }) {
  return (
    <>
      {CLASS_LABELS[d.device_class] ?? d.device_class}{" "}
      {d.class_source === "manual" ? (
        <Badge tone="ok">set by you</Badge>
      ) : d.device_class !== "unknown" ? (
        <span className="muted">({pct(d.class_confidence)} sure)</span>
      ) : null}
    </>
  );
}

function TypeEditor({ device, onChange }: { device: DeviceDetail; onChange: () => void }) {
  const [value, setValue] = useState("");
  const [error, setError] = useState<ApiError>();
  return (
    <div className="type-editor">
      <select className="select" aria-label="Change device type" value={value} onChange={(e) => setValue(e.target.value)}>
        <option value="">Change type…</option>
        {DEVICE_TYPE_ORDER.filter((t) => t !== "unknown").map((t) => <option key={t} value={t}>{CLASS_LABELS[t]}</option>)}
        {device.class_source === "manual" && <option value="auto">Detect automatically</option>}
      </select>
      <Button
        isDisabled={!value}
        onPress={async () => {
          setError(undefined);
          try {
            await api.setDeviceType(device.id, value);
            setValue("");
            onChange();
          } catch (e) {
            setError(e as ApiError);
          }
        }}
      >
        Save
      </Button>
      <ErrorBox error={error} />
    </div>
  );
}

function deviceName(d: Device) {
  return d.display_name || d.hostname || d.last_ip || `Device ${d.id}`;
}

function MergeDialog({ device, onClose }: { device: DeviceDetail; onClose: () => void }) {
  const list = useApi(() => api.devices(undefined, 500), []);
  const [into, setInto] = useState<number | null>(null);
  const [error, setError] = useState<ApiError>();
  const others = (list.data?.items ?? []).filter((d) => d.id !== device.id && !(d.mac && device.mac && d.mac !== device.mac));
  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog">
        <Heading slot="title">Merge {deviceName(device)} into another device</Heading>
        <p>
          Use this only when you know two records are the same physical device, for example an IP-only record and the same
          device seen later with its MAC. All observations move to the chosen device and this record is deleted. Devices with a
          different known MAC are not offered.
        </p>
        <label className="field-label" htmlFor="merge-into">Merge into</label>
        <select id="merge-into" className="select" value={into ?? ""} onChange={(e) => setInto(e.target.value ? Number(e.target.value) : null)}>
          <option value="">Choose a device…</option>
          {others.map((d) => (
            <option key={d.id} value={d.id}>
              #{d.id} {deviceName(d)} {d.last_ip ? `(${d.last_ip})` : ""} {d.mac ?? ""}
            </option>
          ))}
        </select>
        <ErrorBox error={error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button
            variant="primary"
            isDisabled={into === null}
            onPress={async () => {
              try {
                const r = await api.mergeDevice(device.id, into!);
                onClose();
                navigate(`/devices/${r.device_id}`);
              } catch (e) {
                setError(e as ApiError);
              }
            }}
          >
            Merge
          </Button>
        </div>
      </Dialog>
    </Modal>
  );
}

function DeleteDialog({ device, onClose }: { device: DeviceDetail; onClose: () => void }) {
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<ApiError>();
  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog">
        <Heading slot="title">Delete {deviceName(device)}?</Heading>
        <p>
          This removes the device and all its observations, IP history, changes, metrics and connections. The audit log keeps a
          record of the deletion. If the device answers a later scan, it will appear again as new.
        </p>
        <TextField value={typed} onChange={setTyped} autoFocus>
          <Label>Type {device.id} to confirm</Label>
          <Input autoComplete="off" />
        </TextField>
        <ErrorBox error={error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button
            variant="danger"
            isDisabled={typed.trim() !== String(device.id)}
            onPress={async () => {
              try {
                await api.deleteDevice(device.id);
                onClose();
                navigate("/devices");
              } catch (e) {
                setError(e as ApiError);
              }
            }}
          >
            Delete device
          </Button>
        </div>
      </Dialog>
    </Modal>
  );
}

export function DevicesPage({ selectedId }: { selectedId?: number }) {
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const list = useApi(() => api.devices(q || undefined, 500, 0, type || undefined), [q, type], 10000);

  return (
    <>
      <PageHeader
        title="Devices"
        intro="Devices that answered at least one authorized scan. A device missing from a later scan is not necessarily offline."
        actions={<QuickDiscover />}
      />
      <div className="toolbar">
        <SearchField value={q} onChange={setQ} className="search" aria-label="Search devices">
          <Label className="sr-only">Search devices</Label>
          <Input placeholder="Search hostname, IP, MAC or vendor" />
        </SearchField>
        <select className="select type-filter" aria-label="Filter by device type" value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">All types</option>
          {DEVICE_TYPE_ORDER.map((t) => <option key={t} value={t}>{CLASS_LABELS[t]}</option>)}
        </select>
        {list.data && <span className="muted">{list.data.total} device(s)</span>}
      </div>
      <ErrorBox error={list.error} />
      <div className={selectedId ? "split" : ""}>
        <div>
          {!list.data && !list.error && <Loading />}
          {list.data && list.data.items.length === 0 && (
            <Empty title={q ? "No matching devices" : "No devices yet"}>
              {!q && (
                <>
                  Press <strong>Discover devices</strong> above to scan this computer's network.
                </>
              )}
            </Empty>
          )}
          {list.data && list.data.items.length > 0 && <DeviceTable items={list.data.items} selectedId={selectedId} />}
        </div>
        {selectedId !== undefined && <DeviceDetailPanel id={selectedId} />}
      </div>
    </>
  );
}

function DeviceTable({ items, selectedId }: { items: Device[]; selectedId?: number }) {
  return (
    <div className="table-wrap">
      <table>
        <thead>
          <tr>
            <th scope="col">Name</th>
            <th scope="col">IP</th>
            <th scope="col">MAC</th>
            <th scope="col">Vendor</th>
            <th scope="col">Type</th>
            <th scope="col">Identity</th>
            <th scope="col">Last seen</th>
          </tr>
        </thead>
        <tbody>
          {items.map((d) => (
            <tr key={d.id} className={d.id === selectedId ? "selected" : ""}>
              <td>
                <a href={`#/devices/${d.id}`}>{d.display_name || d.hostname || `Device ${d.id}`}</a>
                {d.is_demo && <Badge tone="demo">demo</Badge>}
              </td>
              <td>
                <Mono>{d.last_ip ?? "—"}</Mono>
              </td>
              <td>
                {d.mac ? <Mono>{d.mac}</Mono> : <span className="muted">not visible</span>}
                {d.mac_randomized && <Badge tone="warn">randomized</Badge>}
              </td>
              <td>{d.vendor ?? <span className="muted">—</span>}</td>
              <td title={d.class_reason ?? undefined}>
                <TypeLabel device={d} />
              </td>
              <td>
                <Badge tone={d.identity_basis === "mac" ? "ok" : "warn"}>{IDENTITY_LABELS[d.identity_basis]}</Badge>
              </td>
              <td>{fmtTime(d.last_seen)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function DeviceDetailPanel({ id, onClose = () => navigate("/devices") }: { id: number; onClose?: () => void }) {
  const d = useApi(() => api.device(id), [id]);
  return (
    <aside className="panel" aria-label="Device details">
      <div className="panel-head">
        <h2>{d.data ? d.data.display_name || d.data.hostname || d.data.last_ip : `Device ${id}`}</h2>
        <button className="btn btn-ghost" onClick={onClose} aria-label="Close details">
          ×
        </button>
      </div>
      <ErrorBox error={d.error} />
      {!d.data && !d.error && <Loading />}
      {d.data && (
        <>
          <DeviceActions device={d.data} onChange={d.reload} />
          <h3>Why this device is listed</h3>
          <p>{d.data.why_listed}</p>
          <p className="muted">{d.data.identity_note}</p>
          <DefList
            items={[
              ["IP (latest)", <Mono>{d.data.last_ip}</Mono>],
              ["MAC", d.data.mac ? <Mono>{d.data.mac}</Mono> : "Not visible"],
              ["Hostname", d.data.hostname],
              ["Vendor", d.data.vendor],
              [
                "Type",
                <>
                  <TypeLabel device={d.data} />
                  {d.data.class_reason && <div className="muted small">{d.data.class_source === "manual" ? d.data.class_reason : `Why: ${d.data.class_reason}`}</div>}
                  <TypeEditor device={d.data} onChange={d.reload} />
                </>,
              ],
              [
                "Location",
                d.data.location ? (
                  <>
                    {d.data.location.building}, {d.data.location.floor}{" "}
                    <Badge tone={d.data.location.kind === "documented" ? "ok" : "warn"}>{d.data.location.kind}</Badge>
                    <div className="muted small">
                      {d.data.location.kind === "estimated" && d.data.location.via_ap ? `Via ${d.data.location.via_ap}. ` : ""}
                      {d.data.location.note}
                    </div>
                  </>
                ) : (
                  "Unknown"
                ),
              ],
              ["First seen", fmtTime(d.data.first_seen)],
              ["Last seen", fmtTime(d.data.last_seen)],
            ]}
          />
          {d.data.monitored && (
            <>
              <h3>Monitoring</h3>
              <ReachabilityCharts deviceId={d.data.id} />
            </>
          )}
          <h3>Changes</h3>
          {d.data.changes.length === 0 ? (
            <p className="muted">No changes recorded.</p>
          ) : (
            <ul className="plain">
              {d.data.changes.map((c) => (
                <li key={c.id}>
                  <ChangeText change={c} /> <span className="muted small">{fmtTime(c.changed_at)}</span>
                  {c.scan_job_id && <> · <a href={`#/scans/${c.scan_job_id}`}>scan #{c.scan_job_id}</a></>}
                </li>
              ))}
            </ul>
          )}
          <h3>IP address history</h3>
          <ul className="plain">
            {d.data.ip_history.map((h) => (
              <li key={h.ip}>
                <Mono>{h.ip}</Mono> <span className="muted">{fmtTime(h.first_seen)} → {fmtTime(h.last_seen)}</span>
              </li>
            ))}
          </ul>
          <h3>Observations (evidence)</h3>
          <Card>
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th scope="col">When</th>
                    <th scope="col">Scan</th>
                    <th scope="col">IP</th>
                    <th scope="col">Reason</th>
                    <th scope="col">Services</th>
                  </tr>
                </thead>
                <tbody>
                  {d.data.observations.map((o) => (
                    <tr key={o.id}>
                      <td>{fmtTime(o.observed_at)}</td>
                      <td>{o.scan_job_id ? <a href={`#/scans/${o.scan_job_id}`}>#{o.scan_job_id}</a> : "—"}</td>
                      <td>
                        <Mono>{o.ip}</Mono>
                      </td>
                      <td>{o.state_reason ?? "—"}</td>
                      <td>
                        {o.services.length
                          ? o.services.map((s) => `${s.port}/${s.protocol}${s.name ? ` ${s.name}` : ""} (${s.state})`).join(", ")
                          : "—"}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </Card>
        </>
      )}
    </aside>
  );
}
