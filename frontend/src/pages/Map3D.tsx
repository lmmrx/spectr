import { useEffect, useMemo, useRef, useState } from "react";
import { Dialog, Heading, Input, Label, Modal, NumberField, TextField } from "react-aria-components";
import { ApiError, api } from "../api";
import { Badge, Button, Card, ErrorBox, Loading, Notice } from "../components/ui";
import { Dollhouse, type EngineOptions, type LayerKey, type StopInfo } from "../dollhouse/engine";
import { fmtTime, navigate, useApi } from "../lib";
import type { Scene3D, SceneDevice } from "../types";
import { DeviceDetailPanel } from "./Devices";

const BUILDING_KEY = "spectr-3d-building";
const readBuilding = () => { try { return Number(localStorage.getItem(BUILDING_KEY)) || undefined; } catch { return undefined; } };

export function Map3DPage({ buildingParam }: { buildingParam?: number }) {
  const sites = useApi(() => api.sites(), []);
  const [chosen, setChosen] = useState<number | undefined>(buildingParam ?? readBuilding());
  const buildings = sites.data?.buildings ?? [];
  const bid = buildings.some((b) => b.id === chosen) ? chosen : buildings[0]?.id;

  if (sites.error) return <ErrorBox error={sites.error} />;
  if (!sites.data) return <Loading />;
  if (!buildings.length) return <QuickCreate onDone={sites.reload} />;
  return (
    <Stage
      key={bid}
      buildingId={bid!}
      buildings={buildings.map((b) => ({ id: b.id, name: b.name }))}
      onBuilding={(id) => {
        setChosen(id);
        try { localStorage.setItem(BUILDING_KEY, String(id)); } catch { /* per-viewer convenience only */ }
      }}
    />
  );
}

function QuickCreate({ onDone }: { onDone: () => void }) {
  const [name, setName] = useState("Home");
  const [floors, setFloors] = useState(2);
  const [error, setError] = useState<ApiError>();
  return (
    <>
      <header className="page-head"><div><h1>3D map</h1><p className="muted">A schematic dollhouse of your building with the devices SPECTR found.</p></div></header>
      <Card title="Create a building to start">
        <form
          className="form-row"
          onSubmit={async (e) => {
            e.preventDefault();
            setError(undefined);
            try {
              const { id } = await api.createBuilding({ name, floors, lowest_level: 0 });
              await api.applyTemplate(id, floors === 2 ? "home" : "apartment");
              onDone();
            } catch (err) { setError(err as ApiError); }
          }}
        >
          <TextField value={name} onChange={setName} isRequired maxLength={120}><Label>Name</Label><Input /></TextField>
          <NumberField value={floors} onChange={(v) => setFloors(v || 1)} minValue={1} maxValue={60}><Label>Floors</Label><Input /></NumberField>
          <div className="assign-submit"><Button type="submit" variant="primary" isDisabled={!name.trim()}>Create</Button></div>
        </form>
        <p className="muted small">2 floors start from the furnished home template; other sizes start with the furnished apartment on every floor (bedrooms, bathroom, living room, balcony, kitchen). You can change the layout later.</p>
        <ErrorBox error={error} />
      </Card>
    </>
  );
}

const TRAYS: { key: keyof Scene3D["trays"]; glyph: string; title: string; help: string }[] = [
  { key: "unplaced", glyph: "□", title: "Not yet placed", help: "Fixed devices with no location. Use Place devices." },
  { key: "floor_only", glyph: "▭", title: "On a floor, no position", help: "Documented on a floor; place them in a room to show them in 3D." },
  { key: "roaming", glyph: "↔", title: "Roaming, never pinned", help: "Private (changing) MAC addresses: phones, tablets, laptops." },
  { key: "unidentified", glyph: "?", title: "Unidentified, never pinned", help: "Not enough information. Set a type on the device page if you know it." },
  { key: "elsewhere", glyph: "⌂", title: "In another building", help: "Placed in a different building." },
];
const LAYERS: [LayerKey, string][] = [
  ["walls", "Walls (cut at waist height)"], ["furniture", "Furniture"], ["roomLabels", "Room names"], ["assumed", "Assumed-room outlines"],
  ["devices", "Placed devices"], ["deviceLabels", "Device labels"], ["links", "Evidence-backed links"], ["mascot", "Mascot tour"],
];

function Stage({ buildingId, buildings, onBuilding }: { buildingId: number; buildings: { id: number; name: string }[]; onBuilding: (id: number) => void }) {
  const scene = useApi(() => api.scene(buildingId), [buildingId], 15000);
  const hostRef = useRef<HTMLDivElement>(null);
  const miniRef = useRef<HTMLCanvasElement>(null);
  const engineRef = useRef<Dollhouse | null>(null);
  const [opts, setOpts] = useState<EngineOptions>({
    layers: Object.fromEntries(LAYERS.map(([k]) => [k, true])) as Record<LayerKey, boolean>, exploded: true, floor: "all",
  });
  const [stop, setStop] = useState<StopInfo | null>(null);
  const [selected, setSelected] = useState<number | null>(null);
  const [placeMode, setPlaceMode] = useState(false);
  const [placing, setPlacing] = useState<number | null>(null);
  const [error, setError] = useState<ApiError>();
  const [toast, setToast] = useState<string>();
  const [layoutOpen, setLayoutOpen] = useState(false);
  const data = scene.data;
  const byId = useMemo(() => new Map((data?.devices ?? []).map((d) => [d.id, d])), [data]);
  const floorId = (level: number) => data?.floors.find((f) => f.level === level)?.id;

  // Callbacks read the latest state through a ref, so the engine is created once.
  const live = useRef({ placing, data, byId });
  live.current = { placing, data, byId };
  useEffect(() => {
    if (!hostRef.current) return;
    const engine = new Dollhouse(hostRef.current, miniRef.current, {
      onSelect: (id) => setSelected(id),
      onStop: setStop,
      onPlace: async (level, room, x, z) => {
        const { placing: id, byId: devs } = live.current;
        const fid = live.current.data?.floors.find((f) => f.level === level)?.id;
        if (id === null || fid === undefined) return;
        setError(undefined);
        try {
          await api.placeInRoom({ device_id: id, floor_id: fid, room, x, z, tentative: devs.get(id)?.status === "tentative" });
          setPlacing(null);
          setSelected(id);
          flash(`Placed ${devs.get(id)?.name ?? "device"}.`);
          scene.reload();
        } catch (e) { setError(e as ApiError); }
      },
    });
    engineRef.current = engine;
    return () => { engine.dispose(); engineRef.current = null; };
  }, []); // once per building: <Stage> is keyed by building id, and the callbacks read state through `live`
  useEffect(() => { if (data) engineRef.current?.setScene(data); }, [data]);
  useEffect(() => { engineRef.current?.setOptions(opts); }, [opts]);
  useEffect(() => { engineRef.current?.setPlacing(placing); }, [placing]);

  const flashTimer = useRef(0);
  function flash(msg: string) {
    setToast(msg);
    window.clearTimeout(flashTimer.current);
    flashTimer.current = window.setTimeout(() => setToast(undefined), 3500);
  }

  async function act(fn: () => Promise<unknown>, msg: string) {
    setError(undefined);
    try { await fn(); flash(msg); scene.reload(); } catch (e) { setError(e as ApiError); }
  }

  const sel = selected !== null ? byId.get(selected) : undefined;
  const here = stop ? (data?.devices ?? []).filter((d) => d.room === stop.roomId && (d.status === "placed" || d.status === "tentative")) : [];
  const covered = !opts.exploded && opts.floor === "all" && (data?.floors.length ?? 0) > 1;

  return (
    <div className="m3d">
      <header className="m3d-head">
        <div>
          <h1>3D map</h1>
          <p className="muted small">{data ? `${data.meta.schematic_note} ${data.meta.assumed_note}` : "Loading…"}</p>
        </div>
        <div className="m3d-head-actions">
          {buildings.length > 1 && (
            <select className="select" aria-label="Building" value={buildingId} onChange={(e) => onBuilding(Number(e.target.value))}>
              {buildings.map((b) => <option key={b.id} value={b.id}>{b.name}</option>)}
            </select>
          )}
          <Button onPress={() => setLayoutOpen(true)}>Layout…</Button>
          <Button variant={placeMode ? "primary" : "secondary"} onPress={() => { setPlaceMode(!placeMode); setPlacing(null); }}>
            {placeMode ? "Done placing" : "Place devices"}
          </Button>
        </div>
      </header>
      <ErrorBox error={scene.error ?? error} />
      <div className="m3d-stage">
        <div ref={hostRef} className="m3d-canvas" aria-label="3D dollhouse map" />
        {!data && <div className="m3d-loading"><Loading label="Loading the building…" /></div>}

        <div className="m3d-hud m3d-tl">
          <div className="rec"><span className="rec-dot" aria-hidden="true" />REC · ISO · TOUR</div>
          <div className="muted small">{data?.building.name} · last scan {fmtTime(data?.meta.last_scan)} · tour, not a Wi-Fi survey</div>
        </div>

        <aside className="m3d-hud m3d-trays panel-ish" aria-label="Devices not pinned to a room">
          {placeMode && <p className="m3d-hint">{placing !== null ? `Click where ${byId.get(placing)?.name ?? "it"} is.` : "Choose a fixed device, then click a room."}</p>}
          {data && TRAYS.filter((t) => t.key !== "elsewhere" || data.trays.elsewhere.length).map((t) => (
            <section key={t.key} className={`m3d-tray tray-${t.key}`}>
              <h3><span className="glyph">{t.glyph}</span>{t.title}<span className="count">{data.trays[t.key].length}</span></h3>
              <p className="muted small">{t.help}</p>
              <ul>
                {data.trays[t.key].map((id) => {
                  const d = byId.get(id)!;
                  const pickable = placeMode && d.category === "fixed";
                  return (
                    <li key={id}>
                      <button
                        className={`tray-item ${placing === id ? "placing" : ""}`}
                        onClick={() => { setSelected(id); if (pickable) setPlacing(id); }}
                      >
                        <span className="name">{d.name}{d.floor_name && t.key === "floor_only" ? ` · ${d.floor_name}` : ""}</span>
                        <span className="ip">{d.ip}</span>
                      </button>
                      {d.estimate && <div className="muted small">≈ {d.estimate.floor_name} (controller estimate)</div>}
                    </li>
                  );
                })}
              </ul>
            </section>
          ))}
        </aside>

        <nav className="m3d-hud m3d-tr panel-ish" aria-label="Layers and floors">
          <div className="panel-title">Layers</div>
          {LAYERS.map(([k, t]) => (
            <label key={k}><input type="checkbox" checked={opts.layers[k]} onChange={(e) => setOpts({ ...opts, layers: { ...opts.layers, [k]: e.target.checked } })} /> {t}</label>
          ))}
          <label className="disabled"><input type="checkbox" disabled /> Wi-Fi readings <span className="muted small">(none recorded)</span></label>
          <div className="panel-title spaced">Floors</div>
          <select className="select" aria-label="Floors shown" value={String(opts.floor)} onChange={(e) => setOpts({ ...opts, floor: e.target.value === "all" ? "all" : Number(e.target.value) })}>
            <option value="all">All floors</option>
            {data?.floors.map((f) => <option key={f.id} value={f.level}>{f.name}</option>)}
          </select>
          <Button onPress={() => setOpts({ ...opts, exploded: !opts.exploded })}>{opts.exploded ? "Assemble floors" : "Explode floors"}</Button>
          {covered && <p className="muted small">Lower floors are covered, so their labels are hidden. Pick one floor to see it.</p>}
          <Button onPress={() => engineRef.current?.resetView()}>Reset view</Button>
        </nav>

        <div className="m3d-hud m3d-bl panel-ish">
          <div className="panel-title">Minimap</div>
          <canvas ref={miniRef} className="m3d-minimap" aria-label="Top-down minimap of every floor" />
        </div>

        <section className="m3d-hud m3d-br panel-ish" aria-live="polite" aria-label="Current tour stop">
          {stop ? (
            <>
              <div className="panel-title">Stop {stop.index + 1} / {stop.total} · {stop.roomName}</div>
              <div className="muted small">{stop.floorName}{stop.assumed ? " · assumed room" : ""}</div>
              <div className="reading-badge none small">Wi-Fi reading: <b>none recorded</b> (no survey)</div>
              <div className="small"><b>Devices here:</b>{" "}
                {here.length ? here.map((d, i) => (
                  <span key={d.id}>{i > 0 && ", "}<button className="linklike" onClick={() => setSelected(d.id)}>{d.name}{d.status === "tentative" ? " ?" : ""}</button></span>
                )) : <span className="muted">none placed</span>}
              </div>
            </>
          ) : <div className="muted small">No tour stops in this layout.</div>}
        </section>

        {sel && (
          <div className="m3d-details">
            {placeMode && sel.category === "fixed" && <PlacementActions d={sel} onPick={() => setPlacing(sel.id)} act={act} floorId={floorId} />}
            <DeviceDetailPanel id={sel.id} onClose={() => setSelected(null)} />
          </div>
        )}
        {toast && <div className="m3d-toast" role="status">{toast}</div>}
      </div>
      {layoutOpen && data && <LayoutDialog scene={data} onClose={() => setLayoutOpen(false)} onSaved={(m) => { flash(m); scene.reload(); }} />}
      <p className="muted small m3d-foot">
        {data?.meta.links_note} Manage buildings and floors on <a href="#/sites" onClick={(e) => { e.preventDefault(); navigate("/sites"); }}>Buildings &amp; floors</a>.
      </p>
    </div>
  );
}

function PlacementActions({ d, onPick, act, floorId }: {
  d: SceneDevice; onPick: () => void; act: (fn: () => Promise<unknown>, msg: string) => void; floorId: (level: number) => number | undefined;
}) {
  const fid = d.floor !== null ? floorId(d.floor) : undefined;
  const inRoom = d.room !== null && d.x !== null && d.z !== null && fid !== undefined;
  return (
    <div className="m3d-place-actions">
      <Button variant="primary" onPress={onPick}>{inRoom ? "Move…" : "Place in a room…"}</Button>
      {inRoom && (
        <Button onPress={() => act(() => api.placeInRoom({ device_id: d.id, floor_id: fid!, room: d.room!, x: d.x!, z: d.z!, tentative: d.status !== "tentative" }),
          d.status === "tentative" ? "Marked as confirmed." : "Marked as tentative.")}>
          {d.status === "tentative" ? "Mark confirmed" : "Mark tentative"}
        </Button>
      )}
      {inRoom && <Button onPress={() => act(() => api.assignFloor(d.id, fid!), "Kept on the floor, position removed.")}>Floor only</Button>}
      {d.floor !== null && <Button variant="danger" onPress={() => act(() => api.unassignFloor(d.id), "Location removed.")}>Remove location</Button>}
    </div>
  );
}

function LayoutDialog({ scene, onClose, onSaved }: { scene: Scene3D; onClose: () => void; onSaved: (msg: string) => void }) {
  const [error, setError] = useState<ApiError>();
  const [pending, setPending] = useState<null | { run: (force: boolean) => Promise<{ rooms: number; unplaced: number; placements_imported: number }>; message: string }>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const bid = scene.building.id;

  type Run = (force: boolean) => Promise<{ rooms: number; unplaced: number; placements_imported: number }>;
  async function attempt(run: Run, force = false) {
    setError(undefined);
    setPending(null);
    try {
      const r = await run(force);
      onSaved(`Layout saved: ${r.rooms} rooms${r.placements_imported ? `, ${r.placements_imported} placements imported` : ""}.`);
      onClose();
    } catch (e) {
      const err = e as ApiError;
      if (err.code === "placements_affected") setPending({ run, message: err.message });
      else setError(err);
    }
  }

  async function exportLayout() {
    const { layout } = await api.getLayout(bid);
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(layout, null, 2)], { type: "application/json" }));
    a.download = `${scene.building.name.replace(/[^\w-]+/g, "_")}-layout.json`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
  }

  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog dialog-wide">
        <Heading slot="title">Layout of {scene.building.name}</Heading>
        <p className="small">
          {scene.layout_is_default ? <Badge>default open plan</Badge> : <Badge tone="ok">custom</Badge>} {scene.layout.rooms.length} rooms on {scene.floors.length} floor(s).
          Rooms are schematic and marked assumed unless a layout says otherwise.
        </p>
        <div className="button-row">
          <Button onPress={() => attempt((f) => api.applyTemplate(bid, "home", f))} isDisabled={scene.floors.length < 2}>Use home template (2 floors)</Button>
          <Button onPress={() => attempt((f) => api.applyTemplate(bid, "apartment", f))}>Use apartment (every floor)</Button>
          <Button onPress={() => attempt((f) => api.applyTemplate(bid, "open_plan", f))}>Use open plan</Button>
        </div>
        <div className="button-row">
          <Button onPress={() => fileRef.current?.click()}>Import layout.json…</Button>
          <Button onPress={exportLayout}>Export layout.json</Button>
          <input
            ref={fileRef} type="file" accept=".json,application/json" hidden
            aria-label="Layout file"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              e.target.value = "";
              if (!file) return;
              let parsed: unknown;
              try { parsed = JSON.parse(await file.text()); } catch { setError(new ApiError(0, "bad_json", "That file is not valid JSON.")); return; }
              attempt((f) => api.saveLayout(bid, parsed, f));
            }}
          />
        </div>
        <p className="muted small">A layout.json from the standalone dollhouse can include placements by IP; matching fixed devices are placed too.</p>
        {pending && (
          <Notice tone="warn">
            {pending.message}
            <div className="button-row"><Button variant="danger" onPress={() => attempt(pending.run, true)}>Apply anyway</Button></div>
          </Notice>
        )}
        <ErrorBox error={error} />
        <div className="dialog-actions"><Button onPress={onClose}>Close</Button></div>
      </Dialog>
    </Modal>
  );
}
