import { useEffect, useState } from "react";
import { Checkbox, Dialog, Heading, Input, Label, Modal, NumberField, TextField } from "react-aria-components";
import { ApiError, api } from "../api";
import { Button, Card, ErrorBox, Loading, Notice, PageHeader } from "../components/ui";
import { fmtTime, useApi } from "../lib";
import type { RetentionPolicy } from "../types";

const FIELDS: { key: keyof RetentionPolicy; label: string; help: string; min: number }[] = [
  { key: "stale_devices_days", label: "Devices not seen for", help: "Deletes the device and everything about it. Protects guest privacy.", min: 1 },
  { key: "observations_days", label: "Scan observations", help: "Per-scan sightings (the evidence for each device).", min: 1 },
  { key: "metrics_days", label: "Monitoring history", help: "Reachability and response-time samples.", min: 1 },
  { key: "changes_days", label: "Device change history", help: "IP, hostname and vendor changes.", min: 1 },
  { key: "scan_jobs_days", label: "Scan job records", help: "Finished scans in the history list.", min: 1 },
  { key: "audit_days", label: "Audit log", help: "Kept for at least 90 days.", min: 90 },
];

const SECTIONS: { key: string; label: string }[] = [
  { key: "devices", label: "Devices" },
  { key: "ip_history", label: "IP history" },
  { key: "observations", label: "Scan observations" },
  { key: "changes", label: "Device changes" },
  { key: "scans", label: "Scan jobs" },
  { key: "scopes", label: "Approved scopes" },
  { key: "topology", label: "Connections and evidence" },
  { key: "metrics", label: "Monitoring history" },
  { key: "audit", label: "Audit log" },
];

export function DataPrivacyPage() {
  return (
    <>
      <PageHeader
        title="Data & privacy"
        intro="All data stays in the local SQLite database on this computer. Nothing is uploaded or sent anywhere."
      />
      <RetentionCard />
      <ExportCard />
      <EraseCard />
      <Card title="Backup">
        <p>
          To back up, stop SPECTR and copy <code className="mono">spectr.db</code> from the data folder. To restore, stop SPECTR
          and copy it back. The backup contains the same sensitive details as an export, so store it accordingly.
        </p>
      </Card>
    </>
  );
}

function RetentionCard() {
  const r = useApi(() => api.retention(), []);
  const [policy, setPolicy] = useState<RetentionPolicy>();
  const [error, setError] = useState<ApiError>();
  const [msg, setMsg] = useState<string>();
  useEffect(() => {
    if (r.data) setPolicy(r.data.policy);
  }, [r.data]);

  async function save() {
    setError(undefined);
    try {
      await api.setRetention(policy!);
      setMsg("Retention settings saved.");
      r.reload();
    } catch (e) {
      setError(e as ApiError);
    }
  }
  async function runNow() {
    setError(undefined);
    try {
      const res = await api.runRetention();
      const total = Object.values(res.deleted).reduce((a, b) => a + b, 0);
      setMsg(total ? `Deleted ${total} old record(s).` : "Nothing was old enough to delete.");
      r.reload();
    } catch (e) {
      setError(e as ApiError);
    }
  }

  return (
    <Card title="Retention">
      {!policy && <Loading />}
      {policy && (
        <>
          <p className="muted small">{r.data?.notes}</p>
          <div className="retention-grid">
            {FIELDS.map((f) => {
              const v = policy[f.key];
              return (
                <div key={f.key} className="retention-item">
                  <NumberField
                    value={v ?? NaN}
                    onChange={(n) => setPolicy({ ...policy, [f.key]: Number.isNaN(n) ? null : n })}
                    minValue={f.min}
                    maxValue={3650}
                    isDisabled={v === null}
                  >
                    <Label>{f.label} (days)</Label>
                    <Input />
                  </NumberField>
                  {f.key !== "audit_days" && (
                    <Checkbox
                      className="checkbox"
                      isSelected={v === null}
                      onChange={(keep) => setPolicy({ ...policy, [f.key]: keep ? null : 180 })}
                    >
                      <span className="box" aria-hidden="true" />
                      Keep forever
                    </Checkbox>
                  )}
                  <p className="muted small">{f.help}</p>
                </div>
              );
            })}
          </div>
          <div className="button-row">
            <Button variant="primary" onPress={save}>Save retention</Button>
            <Button onPress={runNow}>Apply now</Button>
          </div>
          {r.data?.last_run && (
            <p className="muted small">Last applied {fmtTime(r.data.last_run.at)}.</p>
          )}
          <ErrorBox error={error} />
          {msg && <p role="status" className="small">{msg}</p>}
        </>
      )}
    </Card>
  );
}

function ExportCard() {
  const [open, setOpen] = useState(false);
  const [sections, setSections] = useState<string[]>(["devices"]);
  const [format, setFormat] = useState<"json" | "csv">("json");
  const [msg, setMsg] = useState<string>();
  return (
    <Card title="Export">
      <p>Download inventory data as JSON (any sections) or CSV (device list only).</p>
      <fieldset className="checks">
        <legend className="field-label">Include</legend>
        {SECTIONS.map((s) => (
          <Checkbox
            key={s.key}
            className="checkbox"
            isSelected={sections.includes(s.key)}
            isDisabled={format === "csv" && s.key !== "devices"}
            onChange={(on) => setSections(on ? [...sections, s.key] : sections.filter((x) => x !== s.key))}
          >
            <span className="box" aria-hidden="true" />
            {s.label}
          </Checkbox>
        ))}
      </fieldset>
      <div className="form-row">
        <div>
          <label className="field-label" htmlFor="exp-format">Format</label>
          <select
            id="exp-format"
            className="select"
            value={format}
            onChange={(e) => {
              const f = e.target.value as "json" | "csv";
              setFormat(f);
              if (f === "csv") setSections(["devices"]);
            }}
          >
            <option value="json">JSON</option>
            <option value="csv">CSV (devices)</option>
          </select>
        </div>
      </div>
      <div className="button-row">
        <Button variant="primary" isDisabled={sections.length === 0} onPress={() => setOpen(true)}>Export…</Button>
      </div>
      {msg && <p role="status" className="small">{msg}</p>}
      {open && (
        <ExportDialog
          sections={sections}
          format={format}
          onClose={() => setOpen(false)}
          onDone={(name) => {
            setOpen(false);
            setMsg(`Saved ${name}.`);
          }}
        />
      )}
    </Card>
  );
}

function ExportDialog({ sections, format, onClose, onDone }: { sections: string[]; format: "json" | "csv"; onClose: () => void; onDone: (n: string) => void }) {
  const [ack, setAck] = useState(false);
  const [error, setError] = useState<ApiError>();
  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog">
        <Heading slot="title">Export sensitive network data?</Heading>
        <Notice tone="warn">
          The file will contain internal IP addresses, MAC addresses, hostnames and possibly details of guest devices. Anyone
          with the file learns the layout of the hotel network. Store it securely, do not email it unencrypted, and delete it
          when no longer needed.
        </Notice>
        <Checkbox className="checkbox" isSelected={ack} onChange={setAck}>
          <span className="box" aria-hidden="true" />I understand this file contains sensitive network details.
        </Checkbox>
        <ErrorBox error={error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button
            variant="primary"
            isDisabled={!ack}
            onPress={async () => {
              try {
                onDone(await api.exportData({ format, sections, acknowledge_sensitive: true }));
              } catch (e) {
                setError(e as ApiError);
              }
            }}
          >
            Download
          </Button>
        </div>
      </Dialog>
    </Modal>
  );
}

const ERASE_PHRASE = "ERASE INVENTORY";

function EraseCard() {
  const [open, setOpen] = useState(false);
  const [typed, setTyped] = useState("");
  const [error, setError] = useState<ApiError>();
  const [msg, setMsg] = useState<string>();
  return (
    <Card title="Erase inventory">
      <p>
        Deletes every device, observation, scan record, connection and monitoring sample. Approved scopes, settings and the
        audit log are kept. This cannot be undone.
      </p>
      <Button variant="danger" onPress={() => setOpen(true)}>Erase inventory…</Button>
      {msg && <p role="status" className="small">{msg}</p>}
      {open && (
        <Modal isOpen isDismissable onOpenChange={(o) => !o && setOpen(false)} className="modal">
          <Dialog className="dialog">
            <Heading slot="title">Erase all inventory data?</Heading>
            <p>This cannot be undone. Consider exporting first.</p>
            <TextField value={typed} onChange={setTyped} autoFocus>
              <Label>Type {ERASE_PHRASE} to confirm</Label>
              <Input autoComplete="off" />
            </TextField>
            <ErrorBox error={error} />
            <div className="dialog-actions">
              <Button onPress={() => setOpen(false)}>Cancel</Button>
              <Button
                variant="danger"
                isDisabled={typed !== ERASE_PHRASE}
                onPress={async () => {
                  try {
                    const r = await api.eraseInventory(typed);
                    setMsg(`Erased ${r.deleted.devices ?? 0} device(s) and related records.`);
                    setOpen(false);
                    setTyped("");
                  } catch (e) {
                    setError(e as ApiError);
                  }
                }}
              >
                Erase
              </Button>
            </div>
          </Dialog>
        </Modal>
      )}
    </Card>
  );
}
