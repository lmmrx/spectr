// Low-poly "dollhouse" renderer for SPECTR's 3D map. Pure three.js; React owns the UI around it.
// Draws only what the scene says: rooms (schematic), placed devices, evidence-backed links, the mascot tour.
import * as THREE from "three";
import { OrbitControls } from "three/addons/controls/OrbitControls.js";
import { CSS2DObject, CSS2DRenderer } from "three/addons/renderers/CSS2DRenderer.js";
import type { LayoutFurniture, LayoutRoom, Scene3D, SceneDevice, SceneLink, WalkPoint } from "../types";

export type LayerKey = "walls" | "furniture" | "roomLabels" | "assumed" | "devices" | "deviceLabels" | "links" | "mascot";
export interface EngineOptions {
  layers: Record<LayerKey, boolean>;
  exploded: boolean;
  floor: "all" | number;
}
export interface StopInfo {
  index: number;
  total: number;
  roomId: string;
  roomName: string;
  floorName: string;
  assumed: boolean;
}
export interface EngineCallbacks {
  onSelect: (deviceId: number) => void;
  onPlace: (level: number, roomId: string, x: number, z: number) => void;
  onStop: (stop: StopInfo | null) => void;
}

const FAMILY_COLOR: Record<string, number> = { network: 0x3f6fd1, computer: 0x6b5bd2, personal: 0x1f8a7a, media: 0xb5577f, unknown: 0x6e6e6e };
const AMBER = 0xd99a1e;
const REL_COLOR: Record<string, number> = { physical_link: 0x3f6fd1, wireless_association: 0x0f8a6a, logical: 0x8a5a00, inferred: 0x7a8694, unknown: 0x7a8694 };
const REL_LABEL: Record<string, string> = {
  physical_link: "Physical link", wireless_association: "Wireless association", logical: "Logical", inferred: "Inferred", unknown: "Unknown",
};
const esc = (s: unknown) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
const M = (color: number, extra: THREE.MeshStandardMaterialParameters = {}) =>
  new THREE.MeshStandardMaterial({ color, roughness: 0.85, metalness: 0, flatShading: true, ...extra });

function canvasTexture(draw: (g: CanvasRenderingContext2D, s: number) => void): THREE.CanvasTexture {
  const c = document.createElement("canvas");
  c.width = c.height = 256;
  draw(c.getContext("2d")!, 256);
  const t = new THREE.CanvasTexture(c);
  t.wrapS = t.wrapT = THREE.RepeatWrapping;
  t.colorSpace = THREE.SRGBColorSpace;
  t.anisotropy = 4;
  return t;
}

export class Dollhouse {
  private renderer: THREE.WebGLRenderer;
  private labels: CSS2DRenderer;
  private scene = new THREE.Scene();
  private camera: THREE.OrthographicCamera;
  private controls: OrbitControls;
  private host: HTMLElement;
  private minimap: HTMLCanvasElement | null;
  private cb: EngineCallbacks;
  private timer = new THREE.Timer();
  private raf = 0;
  private disposed = false;

  private data: Scene3D | null = null;
  private layoutKey = "";
  private levels: number[] = [];
  private floorGroups = new Map<number, THREE.Group>();
  private floorAnim: { t: number; from: Map<number, THREE.Vector3>; to: Map<number, THREE.Vector3> } | null = null;
  private layer: Record<LayerKey, THREE.Object3D[]> = { walls: [], furniture: [], roomLabels: [], assumed: [], devices: [], deviceLabels: [], links: [], mascot: [] };
  private floorPick: THREE.Mesh[] = [];
  private devicePick: THREE.Mesh[] = [];
  private highlights = new Map<string, THREE.Mesh>();
  private deviceObjs: THREE.Object3D[] = [];
  private linkObjs: { line: THREE.Line; label: CSS2DObject; link: SceneLink }[] = [];
  private devicePos = new Map<number, { level: number; x: number; z: number }>();
  private opts: EngineOptions = {
    layers: { walls: true, furniture: true, roomLabels: true, assumed: true, devices: true, deviceLabels: true, links: true, mascot: true },
    exploded: true,
    floor: "all",
  };
  private placing: number | null = null;

  private mascot = new THREE.Group();
  private body!: THREE.Mesh;
  private ringMat = new THREE.MeshBasicMaterial({ color: 0x22c55e, transparent: true, opacity: 0.9, side: THREE.DoubleSide, depthWrite: false });
  private pulseMat = this.ringMat.clone();
  private pulse!: THREE.Mesh;
  private timeline: { kind: "dwell" | "move" | "stairs"; a: WalkPoint; b: WalkPoint; t0: number; dur: number; stop: number }[] = [];
  private stops: WalkPoint[] = [];
  private total = 0;
  private tourT = 0;
  private currentStop = -1;
  private lastDeclutter = 0;

  private woodTex = canvasTexture((g, s) => {
    const shades = ["#d9b68c", "#d2ad81", "#ddbc94", "#cfa97c"];
    for (let i = 0; i < 8; i++) {
      g.fillStyle = shades[i % 4]!;
      g.fillRect(0, (i * s) / 8, s, s / 8);
      g.fillStyle = "rgba(120,80,40,0.25)";
      g.fillRect(0, (i * s) / 8, s, 1.5);
      g.fillRect((i * 97) % s, (i * s) / 8, 1.5, s / 8);
    }
  });
  private tileTex = canvasTexture((g, s) => {
    g.fillStyle = "#ece8e1";
    g.fillRect(0, 0, s, s);
    g.strokeStyle = "#d3ccc0";
    g.lineWidth = 3;
    for (let i = 0; i <= 4; i++) {
      g.beginPath(); g.moveTo((i * s) / 4, 0); g.lineTo((i * s) / 4, s); g.stroke();
      g.beginPath(); g.moveTo(0, (i * s) / 4); g.lineTo(s, (i * s) / 4); g.stroke();
    }
  });
  private MAT = {
    slab: M(0xe6dccd), wall: M(0xf7f2ea), wallCap: M(0xb9ab97), wood: M(0xb5875a), fabric: M(0x8fa3b3), beige: M(0xcdbba3),
    white: M(0xf3f1ed), metal: M(0x9aa0a6), dark: M(0x2f2f33), green: M(0x7fa36b), pot: M(0xb46d4b), bedding: M(0xe9e3d7),
    pillow: M(0xfbfaf7), counterTop: M(0x8d7b68), rug: M(0xc9a6a0), rail: M(0xd9d0c3), pole: M(0x6f6458), water: M(0xbfd6e2),
  };

  constructor(host: HTMLElement, minimap: HTMLCanvasElement | null, cb: EngineCallbacks) {
    this.host = host;
    this.minimap = minimap;
    this.cb = cb;
    this.renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true });
    this.renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    this.renderer.setSize(host.clientWidth, host.clientHeight);
    this.renderer.shadowMap.enabled = true;
    this.renderer.shadowMap.type = THREE.PCFShadowMap;
    this.renderer.toneMapping = THREE.ACESFilmicToneMapping;
    this.renderer.toneMappingExposure = 1.05;
    host.appendChild(this.renderer.domElement);
    this.labels = new CSS2DRenderer();
    this.labels.setSize(host.clientWidth, host.clientHeight);
    this.labels.domElement.className = "dh-label-layer";
    host.appendChild(this.labels.domElement);

    const aspect = host.clientWidth / Math.max(1, host.clientHeight);
    this.camera = new THREE.OrthographicCamera((-20 * aspect) / 2, (20 * aspect) / 2, 10, -10, -300, 600);
    this.controls = new OrbitControls(this.camera, this.renderer.domElement);
    this.controls.enableDamping = true;
    this.controls.screenSpacePanning = true;
    this.controls.minZoom = 0.3;
    this.controls.maxZoom = 6;
    this.controls.maxPolarAngle = Math.PI * 0.47;

    this.scene.add(new THREE.HemisphereLight(0xffffff, 0xd8c9b2, 1.1));
    const sun = new THREE.DirectionalLight(0xfff3e2, 1.7);
    sun.position.set(20, 30, 18);
    sun.target.position.set(6, 0, 0);
    sun.castShadow = true;
    sun.shadow.mapSize.set(2048, 2048);
    Object.assign(sun.shadow.camera, { left: -30, right: 30, top: 30, bottom: -30, near: 1, far: 120 });
    sun.shadow.bias = -0.0005;
    sun.shadow.normalBias = 0.02;
    this.scene.add(sun, sun.target);
    const ground = new THREE.Mesh(new THREE.PlaneGeometry(200, 200), new THREE.ShadowMaterial({ opacity: 0.13 }));
    ground.rotation.x = -Math.PI / 2;
    ground.position.set(6, -0.21, 0);
    ground.receiveShadow = true;
    this.scene.add(ground);
    this.buildMascot();

    const down = { x: 0, y: 0, on: false };
    this.renderer.domElement.addEventListener("pointerdown", (e) => Object.assign(down, { x: e.clientX, y: e.clientY, on: true }));
    this.renderer.domElement.addEventListener("pointerup", (e) => {
      if (down.on && Math.hypot(e.clientX - down.x, e.clientY - down.y) < 5) this.pick(e);
      down.on = false;
    });
    this.resizeObserver.observe(host);
    this.loop = this.loop.bind(this);
    this.raf = requestAnimationFrame(this.loop);
  }

  private resizeObserver = new ResizeObserver(() => this.resize());

  // ------------------------------------------------------------------ public API

  setScene(data: Scene3D): void {
    const key = JSON.stringify([data.building.id, data.floors, data.layout]);
    const first = this.data === null || this.data.building.id !== data.building.id;
    this.data = data;
    if (key !== this.layoutKey) {
      this.layoutKey = key;
      this.buildHouse();
      this.buildTour();
    }
    this.buildDevices();
    this.applyLayers();
    if (first) this.fitView();
  }

  setOptions(o: Partial<EngineOptions>): void {
    const explodeChanged = o.exploded !== undefined && o.exploded !== this.opts.exploded;
    const floorChanged = o.floor !== undefined && o.floor !== this.opts.floor;
    this.opts = { ...this.opts, ...o, layers: { ...this.opts.layers, ...(o.layers ?? {}) } };
    if (explodeChanged) {
      this.floorAnim = {
        t: 0,
        from: new Map([...this.floorGroups].map(([lv, g]) => [lv, g.position.clone()])),
        to: new Map(this.levels.map((lv) => [lv, this.floorOffset(lv, this.opts.exploded)])),
      };
    }
    if (floorChanged && this.data) this.buildTour();
    this.applyLayers();
    if (explodeChanged || floorChanged) this.fitView(true);
  }

  setPlacing(id: number | null): void {
    this.placing = id;
    this.renderer.domElement.style.cursor = id === null ? "" : "crosshair";
  }

  resetView(): void {
    this.fitView();
  }

  dispose(): void {
    this.disposed = true;
    cancelAnimationFrame(this.raf);
    this.resizeObserver.disconnect();
    this.controls.dispose();
    this.scene.traverse((o) => {
      const m = o as THREE.Mesh;
      m.geometry?.dispose?.();
    });
    this.renderer.dispose();
    this.renderer.domElement.remove();
    this.labels.domElement.remove();
  }

  // ------------------------------------------------------------------ building

  private floorOffset(level: number, exploded: boolean): THREE.Vector3 {
    const i = this.levels.indexOf(level);
    const H = this.data!.layout.house;
    if (!exploded) return new THREE.Vector3(0, i * H.storey_height, 0);
    const many = this.levels.length > 3;
    return new THREE.Vector3(0, i * (many ? 3.4 : 4.4), -i * (many ? 5.2 : 7.2));
  }

  private clearGroup(g: THREE.Object3D): void {
    g.traverse((o) => (o as THREE.Mesh).geometry?.dispose?.());
    g.parent?.remove(g);
  }

  private box(w: number, h: number, d: number, mat: THREE.Material | THREE.Material[], x: number, y: number, z: number, parent: THREE.Object3D, shadow = true) {
    const m = new THREE.Mesh(new THREE.BoxGeometry(w, h, d), mat);
    m.position.set(x, y, z);
    m.castShadow = shadow;
    m.receiveShadow = true;
    parent.add(m);
    return m;
  }

  private label(html: string, cls: string, parent: THREE.Object3D, pos: THREE.Vector3, priority: number): CSS2DObject {
    const el = document.createElement("div");
    el.className = `dh-label ${cls}`;
    const inner = document.createElement("div");
    inner.className = "dh-label-inner";
    inner.innerHTML = html;
    el.appendChild(inner);
    const obj = new CSS2DObject(el);
    obj.position.copy(pos);
    obj.userData.priority = priority;
    parent.add(obj);
    return obj;
  }

  private buildHouse(): void {
    const data = this.data!;
    for (const g of this.floorGroups.values()) this.clearGroup(g);
    this.floorGroups.clear();
    for (const k of Object.keys(this.layer) as LayerKey[]) if (k !== "mascot") this.layer[k] = [];
    this.floorPick = [];
    this.highlights.clear();
    this.levels = [...data.floors].map((f) => f.level).sort((a, b) => a - b);
    const L = data.layout;
    const H = L.house;
    for (const lv of this.levels) {
      const g = new THREE.Group();
      g.name = `floor-${lv}`;
      g.userData.level = lv;
      g.position.copy(this.floorOffset(lv, this.opts.exploded));
      this.scene.add(g);
      this.floorGroups.set(lv, g);
    }
    for (const r of L.rooms) {
      const g = this.floorGroups.get(r.floor);
      if (!g) continue;
      for (const rc of r.rects) {
        const tex = (r.material === "tile" ? this.tileTex : this.woodTex).clone();
        tex.needsUpdate = true;
        tex.repeat.set(rc.w / (r.material === "tile" ? 1.6 : 2.4), rc.d / (r.material === "tile" ? 1.6 : 2.4));
        const top = M(0xffffff, { map: tex, flatShading: false });
        const s = this.MAT.slab;
        const m = new THREE.Mesh(new THREE.BoxGeometry(rc.w, 0.2, rc.d), [s, s, top, s, s, s]);
        m.position.set(rc.x + rc.w / 2, -0.1, rc.z + rc.d / 2);
        m.receiveShadow = m.castShadow = true;
        m.userData = { room: r.id, level: r.floor };
        g.add(m);
        this.floorPick.push(m);
      }
      const hl = new THREE.Mesh(new THREE.PlaneGeometry(Math.max(0.2, r.w - 0.2), Math.max(0.2, r.d - 0.2)),
        new THREE.MeshBasicMaterial({ color: 0x22c55e, transparent: true, opacity: 0, depthWrite: false }));
      hl.rotation.x = -Math.PI / 2;
      hl.position.set(r.x + r.w / 2, 0.012, r.z + r.d / 2);
      g.add(hl);
      this.highlights.set(r.id, hl);
      if (r.assumed) {
        const inset = 0.12;
        const pts = [[r.x + inset, r.z + inset], [r.x + r.w - inset, r.z + inset], [r.x + r.w - inset, r.z + r.d - inset], [r.x + inset, r.z + r.d - inset], [r.x + inset, r.z + inset]]
          .map(([x, z]) => new THREE.Vector3(x, 0.015, z));
        const line = new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts), new THREE.LineDashedMaterial({ color: 0x7d7264, dashSize: 0.32, gapSize: 0.22 }));
        line.computeLineDistances();
        g.add(line);
        this.layer.assumed.push(line);
      }
      this.layer.roomLabels.push(this.label(`<b>${esc(r.name)}</b>${r.assumed ? '<span class="tag">assumed</span>' : ""}`, "dh-room",
        g, new THREE.Vector3(r.x + r.w / 2, 0.05, r.z + r.d / 2), 1));
    }
    for (const w of L.walls) {
      const g = this.floorGroups.get(w.floor);
      if (!g) continue;
      const len = w.to - w.from;
      const t = H.wall_thickness;
      const mid = (w.from + w.to) / 2;
      const [x, z, sx, sz] = w.axis === "z" ? [mid, w.at, len + t, t] : [w.at, mid, t, len + t];
      this.layer.walls.push(this.box(sx, H.wall_height, sz, this.MAT.wall, x, H.wall_height / 2, z, g));
      this.layer.walls.push(this.box(sx + 0.002, 0.035, sz + 0.002, this.MAT.wallCap, x, H.wall_height + 0.017, z, g, false));
    }
    const roomFloor = new Map(L.rooms.map((r) => [r.id, r.floor]));
    for (const f of L.furniture) {
      const g = this.floorGroups.get(roomFloor.get(f.room) ?? NaN);
      if (g) this.layer.furniture.push(this.furniture(f, g));
    }
  }

  private furniture(f: LayoutFurniture, parent: THREE.Object3D): THREE.Group {
    const g = new THREE.Group();
    g.position.set(f.x, 0, f.z);
    g.rotation.y = THREE.MathUtils.degToRad(f.rot ?? 0);
    const { w, d } = f;
    const h = f.type === "stairs" ? f.h : Math.min(f.h, 1.2); // cut tall furniture like the walls
    const T = this.MAT;
    const b = (bw: number, bh: number, bd: number, mat: THREE.Material, x: number, y: number, z: number, shadow = true) => this.box(bw, bh, bd, mat, x, y, z, g, shadow);
    const legs = (top: number, legH: number) => {
      for (const [sx, sz] of [[-1, -1], [1, -1], [-1, 1], [1, 1]] as const) b(0.06, legH, 0.06, T.wood, sx * (w / 2 - 0.06), legH / 2, sz * (d / 2 - 0.06));
      b(w, top, d, T.wood, 0, legH + top / 2, 0);
    };
    switch (f.type) {
      case "sofa": case "armchair":
        b(w, h * 0.45, d, T.fabric, 0, h * 0.225, 0); b(w, h * 0.55, d * 0.25, T.fabric, 0, h * 0.72, d * 0.375);
        b(0.16, h * 0.7, d, T.fabric, -w / 2 + 0.08, h * 0.35, 0); b(0.16, h * 0.7, d, T.fabric, w / 2 - 0.08, h * 0.35, 0);
        break;
      case "bed":
        b(w, h * 0.55, d, T.wood, 0, h * 0.275, 0); b(w * 0.96, h * 0.35, d * 0.95, T.bedding, 0, h * 0.72, 0.02);
        b(w * 0.8, 0.12, 0.3, T.pillow, 0, h + 0.02, -d / 2 + 0.25); b(w, h * 1.6, 0.08, T.wood, 0, h * 0.8, -d / 2 + 0.04);
        break;
      case "coffee_table": case "table": case "desk":
        legs(0.05, h - 0.05);
        if (f.type === "desk") b(0.5, 0.32, 0.04, T.dark, 0, h + 0.18, -d / 2 + 0.12);
        break;
      case "chair":
        b(w, 0.06, d, T.wood, 0, 0.45, 0);
        for (const [sx, sz] of [[-1, -1], [1, -1], [-1, 1], [1, 1]] as const) b(0.04, 0.45, 0.04, T.wood, sx * (w / 2 - 0.04), 0.225, sz * (d / 2 - 0.04));
        b(w, 0.45, 0.05, T.wood, 0, 0.7, d / 2 - 0.03);
        break;
      case "tv_stand":
        b(w, h, d, T.wood, 0, h / 2, 0); b(w * 0.85, 0.62, 0.05, T.dark, 0, h + 0.36, 0);
        break;
      case "counter":
        b(w, h - 0.04, d, T.white, 0, (h - 0.04) / 2, 0); b(w + 0.02, 0.05, d + 0.02, T.counterTop, 0, h - 0.02, 0);
        break;
      case "fridge": case "washer":
        b(w, h, d, T.white, 0, h / 2, 0);
        break;
      case "plant": {
        const pot = new THREE.Mesh(new THREE.CylinderGeometry(w * 0.32, w * 0.25, h * 0.35, 8), T.pot);
        pot.position.y = h * 0.175; pot.castShadow = true; g.add(pot);
        const leaves = new THREE.Mesh(new THREE.IcosahedronGeometry(w * 0.55, 0), T.green);
        leaves.position.y = h * 0.65; leaves.castShadow = true; g.add(leaves);
        break;
      }
      case "sink":
        b(w, h, d, T.white, 0, h / 2, 0); b(w * 0.7, 0.04, d * 0.6, T.metal, 0, h + 0.005, 0, false);
        break;
      case "toilet":
        b(w * 0.8, h * 0.55, d * 0.65, T.white, 0, h * 0.275, d * 0.1); b(w, h, d * 0.25, T.white, 0, h / 2, -d / 2 + d * 0.125);
        break;
      case "bathtub":
        b(w, h, d, T.white, 0, h / 2, 0); b(w * 0.85, 0.04, d * 0.7, T.water, 0, h + 0.002, 0, false);
        break;
      case "rug":
        b(w, 0.02, d, T.rug, 0, 0.011, 0, false);
        break;
      case "railing":
        b(w, h, d, T.rail, 0, h / 2, 0);
        break;
      case "stairs":
        for (let i = 0; i < 9; i++) {
          const sh = (h / 9) * (i + 1);
          b(w, sh, d / 9, T.wood, 0, sh / 2, d / 2 - (d / 9) * (i + 0.5));
        }
        break;
      default:
        b(w, h, d, f.type === "bookshelf" || f.type === "wardrobe" || f.type === "shelf" || f.type === "nightstand" ? T.wood : T.beige, 0, h / 2, 0);
    }
    parent.add(g);
    return g;
  }

  private buildDevices(): void {
    const data = this.data!;
    for (const o of this.deviceObjs) this.clearGroup(o);
    for (const l of this.linkObjs) { this.clearGroup(l.line); l.label.parent?.remove(l.label); }
    this.deviceObjs = [];
    this.linkObjs = [];
    this.devicePick = [];
    this.devicePos.clear();
    this.layer.devices = [];
    this.layer.deviceLabels = [];
    this.layer.links = [];
    const roomById = new Map(data.layout.rooms.map((r) => [r.id, r] as [string, LayoutRoom]));
    for (const d of data.devices) {
      if ((d.status !== "placed" && d.status !== "tentative") || d.room === null || d.x === null || d.z === null) continue;
      const room = roomById.get(d.room);
      const g = room ? this.floorGroups.get(room.floor) : undefined;
      if (!g || !room) continue;
      this.devicePos.set(d.id, { level: room.floor, x: d.x, z: d.z });
      const obj = this.deviceMarker(d);
      g.add(obj);
      this.deviceObjs.push(obj);
      this.layer.devices.push(obj);
    }
    for (const link of data.links) {
      if (!this.devicePos.has(link.source) || !this.devicePos.has(link.target)) continue;
      const verified = link.verification_state === "verified";
      const color = link.verification_state === "contradicted" ? 0xb3261e : (REL_COLOR[link.relationship_type] ?? 0x7a8694);
      const mat = verified ? new THREE.LineBasicMaterial({ color }) : new THREE.LineDashedMaterial({ color, dashSize: 0.25, gapSize: 0.18 });
      const line = new THREE.Line(new THREE.BufferGeometry().setFromPoints(new Array(25).fill(0).map(() => new THREE.Vector3())), mat);
      this.scene.add(line);
      const text = `${REL_LABEL[link.relationship_type] ?? link.relationship_type} · ${link.verification_state} · <i>not a cable route</i>`;
      const label = this.label(text, `dh-link ${link.verification_state}`, this.scene, new THREE.Vector3(), 1.5);
      this.linkObjs.push({ line, label, link });
      this.layer.links.push(line, label);
    }
  }

  private deviceMarker(d: SceneDevice): THREE.Group {
    const g = new THREE.Group();
    g.position.set(d.x!, 0, d.z!);
    const tentative = d.status === "tentative";
    const color = tentative ? AMBER : (FAMILY_COLOR[d.family] ?? FAMILY_COLOR.unknown!);
    const pole = new THREE.Mesh(new THREE.CylinderGeometry(0.03, 0.03, 1.25, 6), this.MAT.pole);
    pole.position.y = 0.625; pole.castShadow = true; g.add(pole);
    const head = new THREE.Mesh(tentative ? new THREE.OctahedronGeometry(0.2, 0) : new THREE.SphereGeometry(0.19, 16, 12), M(color, { emissive: color, emissiveIntensity: 0.15 }));
    head.position.y = 1.38; head.castShadow = true; head.userData.deviceId = d.id; g.add(head);
    const base = new THREE.Mesh(new THREE.CylinderGeometry(0.22, 0.26, 0.06, 16), M(color));
    base.position.y = 0.03; base.userData.deviceId = d.id; g.add(base);
    this.devicePick.push(head, base);
    if (tentative) {
      const pts = Array.from({ length: 49 }, (_, i) => { const a = (i / 48) * Math.PI * 2; return new THREE.Vector3(Math.cos(a) * 0.45, 0.02, Math.sin(a) * 0.45); });
      const ring = new THREE.Line(new THREE.BufferGeometry().setFromPoints(pts), new THREE.LineDashedMaterial({ color: AMBER, dashSize: 0.12, gapSize: 0.09 }));
      ring.computeLineDistances(); g.add(ring);
    }
    const glyph = tentative ? '<span class="dh-glyph tentative">?</span>' : '<span class="dh-glyph placed">●</span>';
    const lab = this.label(`${glyph}<b>${esc(d.name)}</b><span class="ip">${esc(d.ip)}</span>`, `dh-device ${d.status}`, g, new THREE.Vector3(0, 1.75, 0), 2);
    lab.element.addEventListener("click", (e) => { e.stopPropagation(); this.cb.onSelect(d.id); });
    this.layer.deviceLabels.push(lab);
    return g;
  }

  // ------------------------------------------------------------------ mascot tour

  private buildMascot(): void {
    const orange = M(0xd97757, { flatShading: false, roughness: 0.6 });
    this.body = new THREE.Mesh(new THREE.CapsuleGeometry(0.26, 0.3, 6, 14), orange);
    this.body.position.y = 0.55; this.body.castShadow = true; this.mascot.add(this.body);
    for (const sx of [-0.09, 0.09]) {
      const eye = new THREE.Mesh(new THREE.SphereGeometry(0.035, 10, 8), this.MAT.dark);
      eye.position.set(sx, 0.68, 0.24); this.mascot.add(eye);
      const foot = this.box(0.11, 0.08, 0.16, M(0xb85c3f), sx * 1.3, 0.04, 0.02, this.mascot);
      foot.userData.foot = sx;
    }
    for (const sx of [-0.3, 0.3]) {
      const arm = new THREE.Mesh(new THREE.CapsuleGeometry(0.05, 0.16, 4, 8), orange);
      arm.position.set(sx, 0.52, 0); arm.rotation.z = sx > 0 ? 0.4 : -0.4; arm.castShadow = true; this.mascot.add(arm);
    }
    const ring = new THREE.Mesh(new THREE.RingGeometry(0.48, 0.56, 48), this.ringMat);
    ring.rotation.x = -Math.PI / 2; ring.position.y = 0.025; this.mascot.add(ring);
    this.pulse = new THREE.Mesh(new THREE.RingGeometry(0.5, 0.54, 48), this.pulseMat);
    this.pulse.rotation.x = -Math.PI / 2; this.pulse.position.y = 0.022; this.mascot.add(this.pulse);
    this.scene.add(this.mascot);
    this.layer.mascot = [this.mascot];
  }

  private buildTour(): void {
    // Tour only the floors on screen: with one floor shown, the mascot never walks a hidden floor.
    const shown = this.opts.floor === "all" ? this.levels : this.levels.filter((l) => l === this.opts.floor);
    const W = this.data!.layout.walk.filter((w) => shown.includes(w.floor));
    this.timeline = [];
    this.stops = [];
    let t = 0;
    for (let i = 0; i < W.length; i++) {
      const a = W[i]!, b = W[(i + 1) % W.length]!;
      if (a.stop) {
        this.stops.push(a);
        this.timeline.push({ kind: "dwell", a, b: a, t0: t, dur: a.dwell ?? 2.5, stop: this.stops.length - 1 });
        t += a.dwell ?? 2.5;
      }
      const stairs = a.floor !== b.floor;
      const dur = stairs ? 2.4 : Math.max(0.2, Math.hypot(b.x - a.x, b.z - a.z) / 1.5);
      if (W.length > 1) this.timeline.push({ kind: stairs ? "stairs" : "move", a, b, t0: t, dur, stop: -1 });
      t += dur;
    }
    this.total = Math.max(t, 0.001);
    this.tourT = 0;
    this.currentStop = -1;
    if (!this.stops.length) this.cb.onStop(null);
  }

  private world(p: { floor?: number; level?: number; x: number; z: number }): THREE.Vector3 {
    const g = this.floorGroups.get((p.floor ?? p.level)!);
    return (g ? g.position.clone() : new THREE.Vector3()).add(new THREE.Vector3(p.x, 0, p.z));
  }

  private updateMascot(dt: number): void {
    if (!this.timeline.length) { this.mascot.visible = false; return; }
    this.tourT = (this.tourT + dt) % this.total;
    const seg = this.timeline.find((s) => this.tourT >= s.t0 && this.tourT < s.t0 + s.dur) ?? this.timeline[0]!;
    const u = (this.tourT - seg.t0) / seg.dur;
    let pos: THREE.Vector3;
    let walking = false;
    if (seg.kind === "dwell") pos = this.world(seg.a);
    else {
      const A = this.world(seg.a), B = this.world(seg.b);
      pos = A.clone().lerp(B, u);
      if (seg.kind === "stairs") pos.y += Math.sin(Math.PI * u) * 1.2;
      this.mascot.rotation.y = Math.atan2(B.x - A.x, B.z - A.z);
      walking = true;
    }
    this.mascot.position.copy(pos);
    this.body.position.y = 0.55 + (walking ? Math.abs(Math.sin(this.tourT * 9)) * 0.05 : 0);
    this.mascot.children.forEach((c) => {
      if (c.userData.foot) c.position.z = walking ? Math.sin(this.tourT * 9 + (c.userData.foot > 0 ? 0 : Math.PI)) * 0.08 : 0.02;
    });
    const active = seg.kind === "dwell";
    this.ringMat.opacity = active ? 0.95 : 0.45;
    this.pulse.scale.setScalar(1 + (active ? u : 0) * 2.2);
    this.pulseMat.opacity = active ? 0.7 * (1 - u) : 0;
    for (const [id, hl] of this.highlights) {
      const mat = hl.material as THREE.MeshBasicMaterial;
      const target = active && this.stops[seg.stop]?.stop === id ? 0.09 : 0;
      mat.opacity += (target - mat.opacity) * 0.15;
    }
    if (active && seg.stop !== this.currentStop) {
      this.currentStop = seg.stop;
      const s = this.stops[seg.stop]!;
      const room = this.data!.layout.rooms.find((r) => r.id === s.stop);
      const floor = this.data!.floors.find((f) => f.level === s.floor);
      this.cb.onStop({ index: seg.stop, total: this.stops.length, roomId: s.stop!, roomName: room?.name ?? s.stop!, floorName: floor?.name ?? "", assumed: room?.assumed ?? true });
    }
  }

  // ------------------------------------------------------------------ layers, picking, view

  private coveredLevels(): Set<number> {
    if (this.opts.exploded || this.opts.floor !== "all") return new Set();
    return new Set(this.levels.slice(0, -1)); // assembled: every floor but the top one is covered
  }

  private applyLayers(): void {
    for (const [lv, g] of this.floorGroups) g.visible = this.opts.floor === "all" || this.opts.floor === lv;
    const covered = this.coveredLevels();
    const levelOf = (o: THREE.Object3D) => { for (let p: THREE.Object3D | null = o; p; p = p.parent) if (p.userData.level !== undefined && p.name.startsWith("floor-")) return p.userData.level as number; return null; };
    for (const k of Object.keys(this.layer) as LayerKey[]) {
      const on = this.opts.layers[k] && (k !== "deviceLabels" || this.opts.layers.devices);
      for (const o of this.layer[k]) {
        const lv = levelOf(o);
        const isLabel = k === "roomLabels" || k === "deviceLabels";
        o.visible = on && !(isLabel && lv !== null && covered.has(lv));
      }
    }
    for (const l of this.linkObjs) {
      const a = this.devicePos.get(l.link.source)!, b = this.devicePos.get(l.link.target)!;
      const shown = this.opts.layers.links && this.floorGroups.get(a.level)!.visible && this.floorGroups.get(b.level)!.visible;
      l.line.visible = shown;
      l.label.visible = shown && !covered.has(a.level) && !covered.has(b.level);
    }
  }

  private pick(e: PointerEvent): void {
    const rect = this.renderer.domElement.getBoundingClientRect();
    const ndc = new THREE.Vector2(((e.clientX - rect.left) / rect.width) * 2 - 1, -((e.clientY - rect.top) / rect.height) * 2 + 1);
    const ray = new THREE.Raycaster();
    ray.setFromCamera(ndc, this.camera);
    const visible = (m: THREE.Object3D) => { for (let p: THREE.Object3D | null = m; p; p = p.parent) if (!p.visible) return false; return true; };
    if (this.placing === null) {
      const hit = ray.intersectObjects(this.devicePick.filter(visible), false)[0];
      if (hit) this.cb.onSelect(hit.object.userData.deviceId as number);
      return;
    }
    const hit = ray.intersectObjects(this.floorPick.filter(visible), false)[0];
    if (!hit) return;
    const { room, level } = hit.object.userData as { room: string; level: number };
    const r = this.data!.layout.rooms.find((x) => x.id === room)!;
    const local = hit.object.parent!.worldToLocal(hit.point.clone());
    const m = 0.25;
    const x = Math.round(THREE.MathUtils.clamp(local.x, r.x + m, r.x + r.w - m) * 20) / 20;
    const z = Math.round(THREE.MathUtils.clamp(local.z, r.z + m, r.z + r.d - m) * 20) / 20;
    this.cb.onPlace(level, room, x, z);
  }

  private fitView(keepAngle = false): void {
    if (!this.data) return;
    const H = this.data.layout.house;
    const lv = this.opts.floor === "all" ? this.levels : this.levels.filter((l) => l === this.opts.floor);
    const box = new THREE.Box3();
    for (const l of lv) {
      const o = this.floorOffset(l, this.opts.exploded);
      box.expandByPoint(new THREE.Vector3(o.x - 0.5, o.y - 0.3, o.z - 0.5));
      box.expandByPoint(new THREE.Vector3(o.x + H.width + 0.5, o.y + 2.2, o.z + H.depth + 0.5));
    }
    const center = box.getCenter(new THREE.Vector3());
    const dir = keepAngle ? this.camera.position.clone().sub(this.controls.target).normalize() : new THREE.Vector3(1, 0.95, 1.15).normalize();
    this.controls.target.copy(center);
    this.camera.position.copy(center).addScaledVector(dir, 80);
    this.camera.lookAt(center);
    this.camera.updateMatrixWorld();
    const inv = this.camera.matrixWorldInverse;
    const pts = [0, 1].flatMap((i) => [0, 1].flatMap((j) => [0, 1].map((k) =>
      new THREE.Vector3(i ? box.max.x : box.min.x, j ? box.max.y : box.min.y, k ? box.max.z : box.min.z).applyMatrix4(inv))));
    const w = Math.max(...pts.map((p) => p.x)) - Math.min(...pts.map((p) => p.x));
    const h = Math.max(...pts.map((p) => p.y)) - Math.min(...pts.map((p) => p.y));
    const fw = this.camera.right - this.camera.left, fh = this.camera.top - this.camera.bottom;
    this.camera.zoom = Math.min(fw / w, fh / h) * 0.9;
    this.camera.updateProjectionMatrix();
    this.controls.update();
  }

  private resize(): void {
    const w = this.host.clientWidth, h = Math.max(1, this.host.clientHeight);
    this.renderer.setSize(w, h);
    this.labels.setSize(w, h);
    const viewH = 20;
    Object.assign(this.camera, { left: (-viewH * w) / h / 2, right: (viewH * w) / h / 2, top: viewH / 2, bottom: -viewH / 2 });
    this.camera.updateProjectionMatrix();
  }

  // ------------------------------------------------------------------ frame loop

  private loop(ts: number): void {
    if (this.disposed) return;
    this.timer.update(ts);
    const dt = Math.min(this.timer.getDelta(), 0.05);
    if (this.floorAnim) {
      this.floorAnim.t = Math.min(1, this.floorAnim.t + dt / 0.8);
      const e = 1 - Math.pow(1 - this.floorAnim.t, 3);
      for (const [lv, g] of this.floorGroups) g.position.lerpVectors(this.floorAnim.from.get(lv)!, this.floorAnim.to.get(lv)!, e);
      if (this.floorAnim.t >= 1) this.floorAnim = null;
    }
    this.updateMascot(dt);
    this.mascot.visible = this.opts.layers.mascot && this.timeline.length > 0;
    this.updateLinks();
    this.controls.update();
    this.renderer.render(this.scene, this.camera);
    this.labels.render(this.scene, this.camera);
    if (ts - this.lastDeclutter > 150) {
      this.declutter();
      this.drawMinimap();
      this.lastDeclutter = ts;
    }
    this.raf = requestAnimationFrame(this.loop);
  }

  private updateLinks(): void {
    for (const l of this.linkObjs) {
      if (!l.line.visible) continue;
      const a = this.devicePos.get(l.link.source)!, b = this.devicePos.get(l.link.target)!;
      const A = this.world(a).add(new THREE.Vector3(0, 1.38, 0));
      const B = this.world(b).add(new THREE.Vector3(0, 1.38, 0));
      const C = A.clone().lerp(B, 0.5).add(new THREE.Vector3(0, 1.0 + A.distanceTo(B) * 0.12, 0));
      const curve = new THREE.QuadraticBezierCurve3(A, C, B);
      l.line.geometry.setFromPoints(curve.getPoints(24));
      if (l.line.material instanceof THREE.LineDashedMaterial) l.line.computeLineDistances();
      l.label.position.copy(curve.getPoint(0.5));
    }
  }

  private declutter(): void {
    const isShown = (o: THREE.Object3D) => { for (let p: THREE.Object3D | null = o; p; p = p.parent) if (!p.visible) return false; return true; };
    const objs = [...this.layer.deviceLabels, ...this.linkObjs.map((l) => l.label), ...this.layer.roomLabels]
      .filter((o): o is CSS2DObject => o instanceof CSS2DObject && isShown(o))
      .sort((a, b) => (b.userData.priority ?? 0) - (a.userData.priority ?? 0));
    const placed: { left: number; right: number; top: number; bottom: number }[] = [];
    const hits = (r: { left: number; right: number; top: number; bottom: number }) => placed.some((p) => r.left < p.right && r.right > p.left && r.top < p.bottom && r.bottom > p.top);
    for (const o of objs) {
      const inner = o.element.firstChild as HTMLElement;
      inner.style.transform = "";
      o.element.classList.remove("dim");
      const r = inner.getBoundingClientRect();
      let dy = 0;
      let rr = { left: r.left - 2, right: r.right + 2, top: r.top - 1, bottom: r.bottom + 1 };
      for (let tries = 0; hits(rr) && tries < 6; tries++) {
        dy -= r.height + 2;
        rr = { ...rr, top: r.top + dy - 1, bottom: r.bottom + dy + 1 };
      }
      if (hits(rr)) { dy = 0; o.element.classList.add("dim"); rr = { left: 0, right: 0, top: 0, bottom: 0 }; }
      if (dy) inner.style.transform = `translateY(${dy}px)`;
      placed.push(rr);
    }
  }

  private drawMinimap(): void {
    const c = this.minimap;
    if (!c || !this.data) return;
    const dpr = Math.min(window.devicePixelRatio, 2);
    const cw = c.clientWidth, ch = c.clientHeight;
    if (!cw || !ch) return;
    if (c.width !== cw * dpr) { c.width = cw * dpr; c.height = ch * dpr; }
    const g = c.getContext("2d")!;
    g.setTransform(dpr, 0, 0, dpr, 0, 0);
    g.clearRect(0, 0, cw, ch);
    const H = this.data.layout.house;
    const n = this.levels.length;
    const pad = 6, gap = 8;
    const s = Math.min((cw - pad * 2 - gap * (n - 1)) / (H.width * n), (ch - pad * 2 - 12) / H.depth);
    const origin = (i: number) => [pad + i * (H.width * s + gap), pad + 12] as const;
    this.levels.forEach((lv, i) => {
      const [ox, oy] = origin(i);
      g.globalAlpha = this.opts.floor === "all" || this.opts.floor === lv ? 1 : 0.35;
      g.fillStyle = "#5a524a"; g.font = "600 9px system-ui";
      // Shorten the floor name until it fits above its own plan, so names never run into each other.
      let name = this.data!.floors.find((f) => f.level === lv)?.name ?? String(lv);
      const maxW = H.width * s;
      while (name.length > 1 && g.measureText(name).width > maxW) name = name.slice(0, -2) + "…";
      g.fillText(name, ox, oy - 3);
      for (const r of this.data!.layout.rooms.filter((r) => r.floor === lv)) {
        g.fillStyle = r.material === "tile" ? "#ece8e1" : "#ecdcc4";
        g.fillRect(ox + r.x * s, oy + r.z * s, r.w * s, r.d * s);
        g.setLineDash(r.assumed ? [3, 2] : []); g.strokeStyle = "#8a7f70"; g.lineWidth = 1;
        g.strokeRect(ox + r.x * s + 0.5, oy + r.z * s + 0.5, r.w * s - 1, r.d * s - 1);
      }
      g.setLineDash([]);
      for (const [id, p] of this.devicePos) {
        if (p.level !== lv) continue;
        const d = this.data!.devices.find((x) => x.id === id)!;
        g.fillStyle = d.status === "tentative" ? "#d99a1e" : `#${(FAMILY_COLOR[d.family] ?? 0x6e6e6e).toString(16).padStart(6, "0")}`;
        g.beginPath(); g.arc(ox + p.x * s, oy + p.z * s, 2.5, 0, Math.PI * 2); g.fill();
      }
    });
    g.globalAlpha = 1;
    if (!this.timeline.length) return;
    const seg = this.timeline.find((x) => this.tourT >= x.t0 && this.tourT < x.t0 + x.dur) ?? this.timeline[0]!;
    const u = (this.tourT - seg.t0) / seg.dur;
    const p = seg.kind === "move" ? { floor: seg.a.floor, x: seg.a.x + (seg.b.x - seg.a.x) * u, z: seg.a.z + (seg.b.z - seg.a.z) * u } : (seg.kind === "stairs" && u >= 0.5 ? seg.b : seg.a);
    const i = this.levels.indexOf(p.floor);
    if (i < 0) return;
    const [ox, oy] = origin(i);
    g.strokeStyle = "#22c55e"; g.lineWidth = 2;
    g.beginPath(); g.arc(ox + p.x * s, oy + p.z * s, 4.5, 0, Math.PI * 2); g.stroke();
    g.fillStyle = "#d97757"; g.beginPath(); g.arc(ox + p.x * s, oy + p.z * s, 2.5, 0, Math.PI * 2); g.fill();
  }
}
