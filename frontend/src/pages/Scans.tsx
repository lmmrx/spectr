import { useEffect, useState, type FormEvent } from "react";
import { Dialog, Heading, Input, Label, Modal, Radio, RadioGroup, TextField } from "react-aria-components";
import { ApiError, api } from "../api";
import { Button, Card, DefList, Empty, ErrorBox, Loading, Mono, Notice, PageHeader, ScanBadge } from "../components/ui";
import { fmtTime, navigate, useApi } from "../lib";
import type { ScanJob, ScanPreview } from "../types";
import { ChangeText } from "./Devices";

const isActive = (j?: ScanJob) => !!j && (j.status === "running" || j.status === "queued");

export function ScansPage({ selectedId }: { selectedId?: number }) {
  // Poll quickly only while a scan is running; otherwise refresh occasionally.
  const [busy, setBusy] = useState(true);
  const scans = useApi(() => api.scans(100), [], busy ? 2000 : 15000);
  const active = scans.data?.items.find(isActive);
  useEffect(() => {
    if (scans.data) setBusy(!!active);
  }, [scans.data, active]);

  return (
    <>
      <PageHeader title="Scans" intro="Every scan is started by an operator, after reviewing the exact target. Nothing runs on a schedule." />
      {active && <ActiveScan job={active} onChange={scans.reload} />}
      <NewScan disabled={!!active} onStarted={scans.reload} />
      {selectedId !== undefined && <ScanDetail id={selectedId} />}
      <Card title="Scan history">
        <ErrorBox error={scans.error} />
        {!scans.data && !scans.error && <Loading />}
        {scans.data?.items.length === 0 && <Empty title="No scans yet" />}
        {scans.data && scans.data.items.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">#</th>
                  <th scope="col">Target</th>
                  <th scope="col">Type</th>
                  <th scope="col">Status</th>
                  <th scope="col">Answered</th>
                  <th scope="col">Started by</th>
                  <th scope="col">Requested</th>
                </tr>
              </thead>
              <tbody>
                {scans.data.items.map((j) => (
                  <tr key={j.id} className={j.id === selectedId ? "selected" : ""}>
                    <td>
                      <a href={`#/scans/${j.id}`}>{j.id}</a>
                    </td>
                    <td>
                      <Mono>{j.target_cidr}</Mono>
                    </td>
                    <td>{j.scan_type.replace("_", " ")}</td>
                    <td>
                      <ScanBadge status={j.status} complete={j.results_complete} />
                    </td>
                    <td>{j.hosts_seen}</td>
                    <td>{j.initiated_by}</td>
                    <td>{fmtTime(j.requested_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  );
}

function ActiveScan({ job, onChange }: { job: ScanJob; onChange: () => void }) {
  const [error, setError] = useState<ApiError>();
  const [stopping, setStopping] = useState(false);
  return (
    <Card
      title={
        <>
          Scan #{job.id} <ScanBadge status={job.status} />
        </>
      }
      actions={
        <Button
          variant="danger"
          isDisabled={stopping}
          onPress={async () => {
            setStopping(true);
            try {
              await api.cancelScan(job.id);
              onChange();
            } catch (e) {
              setError(e as ApiError);
              setStopping(false);
            }
          }}
        >
          {stopping ? "Stopping…" : "Stop scan"}
        </Button>
      }
    >
      <p aria-live="polite">
        Scanning <Mono>{job.target_cidr}</Mono> ({job.address_count} addresses) since {fmtTime(job.started_at ?? job.requested_at)}.
      </p>
      <ErrorBox error={error} />
    </Card>
  );
}

function NewScan({ disabled, onStarted }: { disabled: boolean; onStarted: () => void }) {
  const scopes = useApi(() => api.scopes(), []);
  const status = useApi(() => api.status(), []);
  const [target, setTarget] = useState("");
  const [scanType, setScanType] = useState("host_discovery");
  const [preview, setPreview] = useState<ScanPreview>();
  const [error, setError] = useState<ApiError>();
  const [confirming, setConfirming] = useState(false);

  const approved = (scopes.data ?? []).filter((s) => s.scope_status === "approved");

  async function review(e: FormEvent) {
    e.preventDefault();
    setError(undefined);
    setPreview(undefined);
    try {
      setPreview(await api.previewScan({ target: target.trim(), scan_type: scanType }));
    } catch (err) {
      setError(err as ApiError);
    }
  }

  return (
    <Card title="New scan">
      {approved.length === 0 && scopes.data && (
        <Notice tone="warn">
          No ranges are approved yet. <a href="#/scopes">Approve a range</a> first.
        </Notice>
      )}
      <form className="form form-inline" onSubmit={review}>
        <TextField value={target} onChange={(v) => { setTarget(v); setPreview(undefined); }} isRequired isDisabled={disabled}>
          <Label>Target range</Label>
          <Input placeholder="192.168.10.0/24" autoComplete="off" spellCheck={false} />
        </TextField>
        <RadioGroup value={scanType} onChange={(v) => { setScanType(v); setPreview(undefined); }} className="radios" isDisabled={disabled}>
          <Label>Scan type</Label>
          <Radio value="host_discovery">Host discovery (ping only)</Radio>
          <Radio value="service_light" isDisabled={!status.data?.limits.service_scan_enabled}>
            Light TCP check of common ports{status.data && !status.data.limits.service_scan_enabled ? " (disabled in configuration)" : ""}
          </Radio>
        </RadioGroup>
        <Button type="submit" variant="primary" isDisabled={disabled || !target.trim()}>
          Review scan
        </Button>
      </form>
      {approved.length > 0 && (
        <div className="chips" role="group" aria-label="Fill target">
          {approved.map((s) => (
            <button type="button" className="chip" key={s.id} onClick={() => { setTarget(s.cidr); setPreview(undefined); }}>
              {s.cidr} <span className="muted">({s.label})</span>
            </button>
          ))}
        </div>
      )}
      {disabled && <p className="muted">A scan is running. Wait for it to finish, or stop it.</p>}
      <ErrorBox error={error} />
      {error?.code === "not_approved" && (
        <p>
          <a href="#/scopes">Go to Approved scopes</a>
        </p>
      )}
      {preview && (
        <div className="preview" aria-label="Scan preview">
          <h3>Review before scanning</h3>
          <DefList
            items={[
              ["Target", <Mono>{preview.target}</Mono>],
              ["Addresses", preview.address_count],
              ["Scan type", preview.scan_type.replace("_", " ")],
              ["Interface", preview.interface_name ?? "Not directly attached"],
              ["Local address", preview.local_address ? <Mono>{preview.local_address}</Mono> : "—"],
              ["Approved scope", `${preview.scope.cidr} (${preview.scope.label})`],
              ["Preview expires", fmtTime(preview.expires_at)],
            ]}
          />
          <p className="small">Exact command:</p>
          <pre className="command">{preview.nmap_command.join(" ")}</pre>
          {preview.warnings.length > 0 && (
            <ul className="warnings">
              {preview.warnings.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          )}
          <Button variant="primary" onPress={() => setConfirming(true)}>
            Confirm and start…
          </Button>
        </div>
      )}
      {confirming && preview && (
        <ConfirmScanDialog
          preview={preview}
          onClose={() => setConfirming(false)}
          onStarted={(job) => {
            setConfirming(false);
            setPreview(undefined);
            onStarted();
            navigate(`/scans/${job.id}`);
          }}
        />
      )}
    </Card>
  );
}

export function ConfirmScanDialog({
  preview,
  onClose,
  onStarted,
}: {
  preview: ScanPreview;
  onClose: () => void;
  onStarted: (job: ScanJob) => void;
}) {
  const [typed, setTyped] = useState("");
  const [operator, setOperator] = useState("");
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const matches = typed.trim() === preview.target;

  async function start() {
    setBusy(true);
    setError(undefined);
    try {
      onStarted(await api.startScan({ preview_token: preview.preview_token, confirmed_target: typed.trim(), operator_label: operator || undefined }));
    } catch (e) {
      setError(e as ApiError);
      setBusy(false);
    }
  }

  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog">
        <Heading slot="title">Start scanning {preview.target}?</Heading>
        <p>
          Nmap will probe up to {preview.address_count} addresses on <Mono>{preview.target}</Mono>. Type the target exactly to
          confirm.
        </p>
        <TextField value={typed} onChange={setTyped} autoFocus>
          <Label>Type {preview.target}</Label>
          <Input autoComplete="off" spellCheck={false} />
        </TextField>
        <TextField value={operator} onChange={setOperator} maxLength={80}>
          <Label>Your name (recorded in the audit log)</Label>
          <Input />
        </TextField>
        <ErrorBox error={error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button variant="primary" isDisabled={!matches || busy} onPress={start}>
            Start scan
          </Button>
        </div>
      </Dialog>
    </Modal>
  );
}

function ScanDetail({ id }: { id: number }) {
  const [live, setLive] = useState(true);
  const job = useApi(() => api.scan(id), [id], live ? 2000 : undefined); // a finished scan never changes
  const j = job.data;
  useEffect(() => {
    if (j) setLive(isActive(j));
  }, [j]);
  return (
    <Card title={`Scan #${id}`} actions={<Button variant="ghost" onPress={() => navigate("/scans")}>Close</Button>}>
      <ErrorBox error={job.error} />
      {j && (
        <>
          {!j.results_complete && j.status !== "running" && j.status !== "queued" && (
            <Notice tone="warn">Results for this scan are incomplete. Devices may be missing.</Notice>
          )}
          <DefList
            items={[
              ["Target", <Mono>{j.target_cidr}</Mono>],
              ["Status", <ScanBadge status={j.status} complete={j.results_complete} />],
              ["Message", j.message],
              ["Devices that answered", j.hosts_seen],
              ["Interface", j.interface_name],
              ["Local address", j.local_address],
              ["Started by", j.initiated_by],
              ["Requested", fmtTime(j.requested_at)],
              ["Started", fmtTime(j.started_at)],
              ["Finished", fmtTime(j.finished_at)],
              ["Nmap version", j.nmap_version],
            ]}
          />
          <p className="small">Command run:</p>
          <pre className="command">{["nmap", ...j.nmap_args].join(" ")}</pre>
          {j.status !== "running" && j.status !== "queued" && <ScanChangesView id={j.id} />}
        </>
      )}
    </Card>
  );
}

function ScanChangesView({ id }: { id: number }) {
  const c = useApi(() => api.scanChanges(id), [id]);
  if (c.error) return <ErrorBox error={c.error} />;
  if (!c.data) return <Loading />;
  const d = c.data;
  return (
    <section aria-label="Changes in this scan">
      <h3>Compared with the previous scan of this range</h3>
      {d.comparable ? (
        <div className="grid-3">
          <div>
            <h4>New since scan #{d.previous_scan_id} ({d.new_since_previous.length})</h4>
            <DeviceRefList items={d.new_since_previous} />
          </div>
          <div>
            <h4>Not seen this time ({d.not_seen_since_previous.length})</h4>
            <p className="muted small">May be asleep, isolated, moved, or off. Not seen is not proof of offline.</p>
            <DeviceRefList items={d.not_seen_since_previous} />
          </div>
          <div>
            <h4>Changed ({d.field_changes.length})</h4>
            {d.field_changes.length === 0 ? (
              <p className="muted">None.</p>
            ) : (
              <ul className="plain">
                {d.field_changes.map((ch) => (
                  <li key={ch.id}>
                    <a href={`#/devices/${ch.device_id}`}>#{ch.device_id}</a> <ChangeText change={ch} />
                  </li>
                ))}
              </ul>
            )}
          </div>
        </div>
      ) : (
        <p className="muted">
          {d.reason} {d.first_seen.length > 0 && `${d.first_seen.length} device(s) were seen for the first time in this scan.`}
        </p>
      )}
    </section>
  );
}

function DeviceRefList({ items }: { items: { id: number; label: string | null; ip: string | null }[] }) {
  if (items.length === 0) return <p className="muted">None.</p>;
  return (
    <ul className="plain">
      {items.map((x) => (
        <li key={x.id}>
          <a href={`#/devices/${x.id}`}>{x.label ?? `Device ${x.id}`}</a> <Mono>{x.ip}</Mono>
        </li>
      ))}
    </ul>
  );
}
