import { useState, type FormEvent } from "react";
import { Checkbox, Dialog, Heading, Input, Label, Modal, TextArea, TextField } from "react-aria-components";
import { ApiError, api } from "../api";
import { Badge, Button, Card, Empty, ErrorBox, Loading, Mono, Notice, PageHeader } from "../components/ui";
import { fmtTime, normalizeCidr, useApi } from "../lib";
import type { Scope } from "../types";

export function ScopesPage() {
  const scopes = useApi(() => api.scopes(), []);
  const ifaces = useApi(() => api.interfaces(), []);
  const [revoking, setRevoking] = useState<Scope | null>(null);

  return (
    <>
      <PageHeader
        title="Approved scopes"
        intro="SPECTR only scans inside ranges approved here. Being able to reach a network does not mean you may scan it."
      />
      <Notice tone="warn">
        Approve only ranges you have written permission to scan. Guest Wi-Fi networks normally should not be scanned. Knowing
        a Wi-Fi password is not permission.
      </Notice>
      <div className="grid-2">
        <ApproveForm onDone={scopes.reload} suggestions={(ifaces.data ?? []).filter((i) => i.proposed_target)} />
        <Card title="Detected interfaces">
          <p className="muted small">Suggestions only. Selecting one fills in the form; it does not approve anything.</p>
          <ErrorBox error={ifaces.error} />
          {ifaces.data?.length === 0 && <p className="muted">No IPv4 interfaces found.</p>}
          <ul className="plain">
            {ifaces.data?.map((i) => (
              <li key={`${i.name}-${i.address}`}>
                <strong>{i.name}</strong> {i.is_up ? "" : <Badge>down</Badge>} <Mono>{i.address}</Mono> on <Mono>{i.network}</Mono>
                {i.proposal_notes.map((n, k) => (
                  <div key={k} className="muted small">
                    {n}
                  </div>
                ))}
              </li>
            ))}
          </ul>
        </Card>
      </div>
      <Card title="Scopes">
        <ErrorBox error={scopes.error} />
        {!scopes.data && !scopes.error && <Loading />}
        {scopes.data?.length === 0 && <Empty title="No scopes approved yet" />}
        {scopes.data && scopes.data.length > 0 && (
          <div className="table-wrap">
            <table>
              <thead>
                <tr>
                  <th scope="col">Range</th>
                  <th scope="col">Label</th>
                  <th scope="col">Addresses</th>
                  <th scope="col">Status</th>
                  <th scope="col">Approved</th>
                  <th scope="col">
                    <span className="sr-only">Actions</span>
                  </th>
                </tr>
              </thead>
              <tbody>
                {scopes.data.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <Mono>{s.cidr}</Mono>
                    </td>
                    <td>
                      {s.label}
                      {s.notes && <div className="muted small">{s.notes}</div>}
                    </td>
                    <td>{s.address_count}</td>
                    <td>
                      <Badge tone={s.scope_status === "approved" ? "ok" : "neutral"}>{s.scope_status}</Badge>
                      {s.revoked_at && <div className="muted small">by {s.revoked_by}, {fmtTime(s.revoked_at)}</div>}
                    </td>
                    <td>
                      {s.approved_by}
                      <div className="muted small">{fmtTime(s.approved_at)}</div>
                    </td>
                    <td>
                      {s.scope_status === "approved" && (
                        <Button variant="danger" onPress={() => setRevoking(s)}>
                          Revoke
                        </Button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      {revoking && (
        <RevokeDialog
          scope={revoking}
          onClose={() => setRevoking(null)}
          onDone={() => {
            setRevoking(null);
            scopes.reload();
          }}
        />
      )}
    </>
  );
}

function ApproveForm({ onDone, suggestions }: { onDone: () => void; suggestions: { name: string; proposed_target: string | null }[] }) {
  const [cidr, setCidr] = useState("");
  const [confirm, setConfirm] = useState("");
  const [label, setLabel] = useState("");
  const [notes, setNotes] = useState("");
  const [operator, setOperator] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const [ok, setOk] = useState<string>();

  const norm = normalizeCidr(cidr);
  const ready = !!norm && confirm.trim() === norm.cidr && label.trim() !== "" && authorized && !busy;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!ready) return;
    setBusy(true);
    setError(undefined);
    try {
      const s = await api.approveScope({
        cidr,
        confirm_cidr: confirm.trim(),
        label,
        notes: notes || undefined,
        operator_label: operator || undefined,
      });
      setOk(`Approved ${s.cidr}.`);
      setCidr("");
      setConfirm("");
      setLabel("");
      setNotes("");
      setAuthorized(false);
      onDone();
    } catch (err) {
      setError(err as ApiError);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card title="Approve a range">
      <form onSubmit={submit} className="form">
        {suggestions.length > 0 && (
          <div className="chips" role="group" aria-label="Fill from detected interface">
            {suggestions.map((s) => (
              <button type="button" key={s.name} className="chip" onClick={() => setCidr(s.proposed_target ?? "")}>
                {s.proposed_target} <span className="muted">({s.name})</span>
              </button>
            ))}
          </div>
        )}
        <TextField value={cidr} onChange={setCidr} isRequired>
          <Label>Range (CIDR)</Label>
          <Input placeholder="192.168.10.0/24" autoComplete="off" spellCheck={false} />
        </TextField>
        {cidr && !norm && <p className="field-error">Enter an IPv4 range such as 192.168.10.0/24.</p>}
        {norm && (
          <p className="muted small">
            This approves <Mono>{norm.cidr}</Mono>: {norm.count} addresses.
          </p>
        )}
        <TextField value={confirm} onChange={setConfirm} isRequired>
          <Label>Type the range again to confirm{norm ? ` (${norm.cidr})` : ""}</Label>
          <Input autoComplete="off" spellCheck={false} />
        </TextField>
        <TextField value={label} onChange={setLabel} isRequired maxLength={120}>
          <Label>Label</Label>
          <Input placeholder="Staff LAN, 2nd floor" />
        </TextField>
        <TextField value={notes} onChange={setNotes} maxLength={1000}>
          <Label>Authorization reference (optional)</Label>
          <TextArea rows={2} placeholder="e.g. Permission email from IT manager, 2026-10-20" />
        </TextField>
        <TextField value={operator} onChange={setOperator} maxLength={80}>
          <Label>Your name (recorded in the audit log)</Label>
          <Input />
        </TextField>
        <Checkbox isSelected={authorized} onChange={setAuthorized} className="checkbox">
          <span className="box" aria-hidden="true" />I have permission from the network owner to scan this range.
        </Checkbox>
        <ErrorBox error={error} />
        {ok && <p role="status" className="ok-text">{ok}</p>}
        <Button type="submit" variant="primary" isDisabled={!ready}>
          Approve range
        </Button>
      </form>
    </Card>
  );
}

function RevokeDialog({ scope, onClose, onDone }: { scope: Scope; onClose: () => void; onDone: () => void }) {
  const [error, setError] = useState<ApiError>();
  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog">
        <Heading slot="title">Revoke {scope.cidr}?</Heading>
        <p>New scans of this range will be refused. Existing inventory data is kept.</p>
        <ErrorBox error={error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Keep</Button>
          <Button
            variant="danger"
            onPress={async () => {
              try {
                await api.revokeScope(scope.id);
                onDone();
              } catch (e) {
                setError(e as ApiError);
              }
            }}
          >
            Revoke
          </Button>
        </div>
      </Dialog>
    </Modal>
  );
}
