import { useState, type FormEvent } from "react";
import { Dialog, Heading, Input, Label, Modal, NumberField, TextField } from "react-aria-components";
import { ApiError, api } from "../api";
import { Badge, Button, Card, Empty, ErrorBox, Loading, Mono, Notice, PageHeader } from "../components/ui";
import { fmtTime, useApi } from "../lib";
import type { SiteFloor, Sites } from "../types";

export function SitesPage() {
  const sites = useApi(() => api.sites(), [], 15000);
  return (
    <>
      <PageHeader
        title="Buildings & floors"
        intro="Document where access points and switches are. Client floors are only estimated, from the AP a controller reports them on."
      />
      <Notice>
        Floors are never guessed from IP addresses or signal strength. A client appears on a floor only when a controller
        integration reports it associated with an access point that you placed on that floor. That is an estimate, not a guaranteed
        physical location.
      </Notice>
      <ErrorBox error={sites.error} />
      {!sites.data && !sites.error && <Loading />}
      {sites.data && (
        <>
          {sites.data.buildings.length === 0 && <Empty title="No buildings documented yet" />}
          {sites.data.buildings.map((b) => (
            <BuildingView key={b.id} building={b} data={sites.data!} onChange={sites.reload} />
          ))}
          <AddBuilding onDone={sites.reload} />
        </>
      )}
    </>
  );
}

function BuildingView({ building, data, onChange }: { building: Sites["buildings"][number]; data: Sites; onChange: () => void }) {
  const [error, setError] = useState<ApiError>();
  const [deleting, setDeleting] = useState(false);
  const [device, setDevice] = useState("");
  const [floor, setFloor] = useState("");
  const [notes, setNotes] = useState("");

  async function act(fn: () => Promise<unknown>) {
    setError(undefined);
    try {
      await fn();
      onChange();
    } catch (e) {
      setError(e as ApiError);
    }
  }

  return (
    <Card
      title={building.name}
      actions={
        <>
          <a className="btn btn-secondary" href={`#/map3d/${building.id}`}>Open in 3D</a>
          <Button variant="danger" onPress={() => setDeleting(true)}>Delete…</Button>
        </>
      }
    >
      <ol className="floor-stack" aria-label={`Floors of ${building.name}, top floor first`}>
        {building.floors.map((f) => (
          <FloorRow key={f.id} floor={f} onUnassign={(id) => act(() => api.unassignFloor(id))} onRename={(n) => act(() => api.renameFloor(f.id, n))} />
        ))}
      </ol>
      <form
        className="form-row assign-row"
        onSubmit={(e: FormEvent) => {
          e.preventDefault();
          if (device && floor) act(() => api.assignFloor(Number(device), Number(floor), notes || undefined)).then(() => { setDevice(""); setNotes(""); });
        }}
      >
        <div>
          <label className="field-label" htmlFor={`assign-dev-${building.id}`}>Access point or switch</label>
          <select id={`assign-dev-${building.id}`} className="select" value={device} onChange={(e) => setDevice(e.target.value)}>
            <option value="">Choose…</option>
            {data.assignable_devices.map((d) => (
              <option key={d.id} value={d.id}>{d.label} {d.ip ? `(${d.ip})` : ""}{d.assigned ? " · placed" : ""}</option>
            ))}
          </select>
        </div>
        <div>
          <label className="field-label" htmlFor={`assign-floor-${building.id}`}>Floor</label>
          <select id={`assign-floor-${building.id}`} className="select" value={floor} onChange={(e) => setFloor(e.target.value)}>
            <option value="">Choose…</option>
            {building.floors.map((f) => <option key={f.id} value={f.id}>{f.name}</option>)}
          </select>
        </div>
        <div>
          <label className="field-label" htmlFor={`assign-notes-${building.id}`}>Where on the floor (optional)</label>
          <input id={`assign-notes-${building.id}`} className="select" value={notes} maxLength={500} onChange={(e) => setNotes(e.target.value)} placeholder="e.g. corridor by room 312" />
        </div>
        <div className="assign-submit">
          <Button type="submit" variant="primary" isDisabled={!device || !floor}>Place on floor</Button>
        </div>
      </form>
      {data.assignable_devices.length === 0 && (
        <p className="muted small">No network equipment in the inventory yet. Run a scan or collect from a controller integration first.</p>
      )}
      <ErrorBox error={error} />
      {deleting && (
        <Modal isOpen isDismissable onOpenChange={(o) => !o && setDeleting(false)} className="modal">
          <Dialog className="dialog">
            <Heading slot="title">Delete {building.name}?</Heading>
            <p>Its floors and all floor placements are removed. Devices stay in the inventory.</p>
            <div className="dialog-actions">
              <Button onPress={() => setDeleting(false)}>Cancel</Button>
              <Button variant="danger" onPress={() => act(() => api.deleteBuilding(building.id)).then(() => setDeleting(false))}>Delete</Button>
            </div>
          </Dialog>
        </Modal>
      )}
    </Card>
  );
}

function FloorRow({ floor: f, onUnassign, onRename }: { floor: SiteFloor; onUnassign: (id: number) => void; onRename: (name: string) => void }) {
  const [editing, setEditing] = useState(false);
  const [name, setName] = useState(f.name);
  const [showClients, setShowClients] = useState(false);
  return (
    <li className="floor">
      <div className="floor-name">
        {editing ? (
          <form onSubmit={(e) => { e.preventDefault(); onRename(name); setEditing(false); }} className="rename">
            <input aria-label="Floor name" className="select" value={name} maxLength={120} onChange={(e) => setName(e.target.value)} autoFocus />
            <Button type="submit">Save</Button>
          </form>
        ) : (
          <>
            <strong>{f.name}</strong>
            <button type="button" className="link-btn" onClick={() => setEditing(true)} aria-label={`Rename ${f.name}`}>rename</button>
          </>
        )}
      </div>
      <div className="floor-body">
        <div className="chips" aria-label={`Equipment documented on ${f.name}`}>
          {f.infrastructure.length === 0 && <span className="muted small">No equipment documented</span>}
          {f.infrastructure.map((d) => (
            <span key={d.device_id} className="device-chip" title={`Placed by ${d.assigned_by}, ${fmtTime(d.assigned_at)}${d.notes ? ` · ${d.notes}` : ""}`}>
              <a href={`#/devices/${d.device_id}`}>{d.label}</a>
              {d.notes && <span className="muted small"> · {d.notes}</span>}
              <button type="button" className="link-btn" aria-label={`Remove ${d.label} from ${f.name}`} onClick={() => onUnassign(d.device_id)}>×</button>
            </span>
          ))}
        </div>
        <div className="floor-clients">
          {f.estimated_clients.length === 0 ? (
            <span className="muted small">No clients with an estimated location</span>
          ) : (
            <>
              <button type="button" className="link-btn" aria-expanded={showClients} onClick={() => setShowClients(!showClients)}>
                {f.estimated_clients.length} client(s), estimated
              </button>
              {showClients && (
                <ul className="plain small">
                  {f.estimated_clients.map((c) => (
                    <li key={c.device_id}>
                      <a href={`#/devices/${c.device_id}`}>{c.label}</a> <Mono>{c.ip}</Mono>{" "}
                      <Badge>estimated</Badge> <span className="muted">via {c.via_ap ?? "AP"}, {fmtTime(c.observed_at)}</span>
                    </li>
                  ))}
                </ul>
              )}
            </>
          )}
        </div>
      </div>
    </li>
  );
}

function AddBuilding({ onDone }: { onDone: () => void }) {
  const [name, setName] = useState("");
  const [floors, setFloors] = useState(5);
  const [ground, setGround] = useState(false);
  const [error, setError] = useState<ApiError>();
  return (
    <Card title="Add a building">
      <form
        className="form-row"
        onSubmit={async (e) => {
          e.preventDefault();
          setError(undefined);
          try {
            await api.createBuilding({ name, floors, lowest_level: ground ? 0 : 1 });
            setName("");
            onDone();
          } catch (err) {
            setError(err as ApiError);
          }
        }}
      >
        <TextField value={name} onChange={setName} isRequired maxLength={120}>
          <Label>Name</Label>
          <Input placeholder="Main building" />
        </TextField>
        <NumberField value={floors} onChange={(v) => setFloors(v || 1)} minValue={1} maxValue={60}>
          <Label>Floors</Label>
          <Input />
        </NumberField>
        <div>
          <label className="field-label" htmlFor="lowest">Lowest floor</label>
          <select id="lowest" className="select" value={ground ? "0" : "1"} onChange={(e) => setGround(e.target.value === "0")}>
            <option value="1">Floor 1</option>
            <option value="0">Ground floor</option>
          </select>
        </div>
        <div className="assign-submit">
          <Button type="submit" variant="primary" isDisabled={!name.trim()}>Add building</Button>
        </div>
      </form>
      <ErrorBox error={error} />
    </Card>
  );
}
