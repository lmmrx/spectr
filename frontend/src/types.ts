// Shapes returned by the SPECTR backend. All strings from the network are
// untrusted; React escapes them when rendered as text, and they are never
// inserted as HTML.

export interface SystemStatus {
  version: string;
  bind_host: string;
  remote_access: boolean;
  scheduled_scanning: boolean;
  monitoring_enabled?: boolean;
  activity?: string | null;
  nmap: { found: boolean; version: string | null };
  limits: {
    max_scan_addresses: number;
    scan_timeout_seconds: number;
    nmap_max_rate: number;
    nmap_host_timeout_seconds: number;
    allow_public_targets: boolean;
    service_scan_enabled: boolean;
  };
  active_scan_id: number | null;
  visibility_notice: string;
}

export interface NetInterface {
  name: string;
  is_up: boolean;
  address: string;
  netmask: string;
  network: string;
  address_count: number;
  mac: string | null;
  proposed_target: string | null;
  proposal_notes: string[];
}

export interface Scope {
  id: number;
  cidr: string;
  label: string;
  scope_status: "approved" | "revoked";
  approved_by: string;
  approved_at: string;
  revoked_by: string | null;
  revoked_at: string | null;
  notes: string | null;
  address_count: number;
}

export type ScanStatus = "queued" | "running" | "completed" | "cancelled" | "timed_out" | "failed" | "interrupted";

export interface ScanJob {
  id: number;
  target_cidr: string;
  scope_id: number | null;
  scan_type: string;
  status: ScanStatus;
  results_complete: boolean;
  initiated_by: string;
  interface_name: string | null;
  local_address: string | null;
  address_count: number;
  nmap_args: string[];
  nmap_version: string | null;
  requested_at: string;
  started_at: string | null;
  finished_at: string | null;
  hosts_seen: number;
  message: string | null;
}

export interface ScanPreview {
  preview_token: string;
  expires_at: string;
  target: string;
  address_count: number;
  scan_type: string;
  interface_name: string | null;
  local_address: string | null;
  scope: { id: number; cidr: string; label: string };
  nmap_command: string[];
  warnings: string[];
  confirmation_instruction: string;
}

export interface Device {
  id: number;
  identity_basis: "mac" | "ip_hostname" | "ip_only";
  display_name: string | null;
  mac: string | null;
  mac_randomized: boolean;
  hostname: string | null;
  vendor: string | null;
  device_class: string;
  class_confidence: number;
  class_reason: string | null;
  class_source?: "auto" | "manual";
  last_ip: string | null;
  first_seen: string;
  last_seen: string;
  is_demo: boolean;
}

export interface Observation {
  id: number;
  scan_job_id: number | null;
  observed_at: string;
  source: string;
  ip: string | null;
  mac: string | null;
  hostname: string | null;
  vendor: string | null;
  host_state: string;
  state_reason: string | null;
  services: { protocol: string; port: number; state: string; name: string | null }[];
}

export interface DeviceDetail extends Device {
  identity_note: string;
  why_listed: string;
  ip_history: { ip: string; first_seen: string; last_seen: string; source: string }[];
  observations: Observation[];
  changes: DeviceChange[];
  monitored: boolean;
  location?: DeviceLocation | null;
}

export interface Page<T> {
  total: number;
  limit: number;
  offset: number;
  items: T[];
}

export type RelationshipType = "physical_link" | "wireless_association" | "logical" | "inferred" | "unknown";
export type VerificationState = "verified" | "unverified" | "stale" | "contradicted";

export interface TopoNode {
  id: number | string;
  label: string;
  ip: string | null;
  mac: string | null;
  hostname: string | null;
  vendor: string | null;
  device_class: string;
  class_confidence: number;
  identity_basis: string;
  identity_note: string;
  last_seen: string;
  is_demo: boolean;
}

export interface TopoEdge {
  id: number | string;
  source: number | string;
  target: number | string;
  relationship_type: RelationshipType;
  verification_state: VerificationState;
  confidence: number;
  evidence_source: string;
  observed_at: string;
  explanation: string;
  supporting_evidence: number;
  contradicting_evidence: number;
  first_observed: string;
  is_demo: boolean;
}

export interface Topology {
  nodes: TopoNode[];
  edges: TopoEdge[];
  hidden_edges_without_evidence: number;
  stale_after_hours: number;
  notice: string;
}

export interface EdgeEvidence {
  id: number | string;
  evidence_source: string;
  observed_at: string;
  supports: boolean;
  scan_job_id: number | null;
  details: Record<string, unknown>;
}

export interface EdgeDetail extends TopoEdge {
  evidence: EdgeEvidence[];
  source_device: TopoNode;
  target_device: TopoNode;
}

export interface Overview {
  devices_total: number;
  devices_by_identity: Record<string, number>;
  devices_by_class: Record<string, number>;
  approved_scopes: number;
  scans_total: number;
  last_scan: ScanJob | null;
  active_scan: ScanJob | null;
  edges_by_state: Record<string, number>;
}

export interface DeviceChange {
  id: number;
  device_id: number;
  scan_job_id: number | null;
  changed_at: string;
  change_type: "first_seen" | "ip_changed" | "hostname_changed" | "vendor_changed" | "merged" | string;
  old_value: string | null;
  new_value: string | null;
}

export interface ScanChanges {
  scan_id: number;
  previous_scan_id: number | null;
  comparable: boolean;
  reason: string | null;
  field_changes: DeviceChange[];
  first_seen: DeviceChange[];
  new_since_previous: { id: number; label: string | null; ip: string | null; identity_basis: string }[];
  not_seen_since_previous: { id: number; label: string | null; ip: string | null; identity_basis: string }[];
}

export type MonitorState =
  | "unknown"
  | "reachable"
  | "not_responding"
  | "unreachable"
  | "identity_mismatch"
  | "skipped_out_of_scope"
  | "skipped_no_ip";

export interface MonitorTargetInfo {
  device_id: number;
  label: string;
  ip: string | null;
  identity_basis: string;
  in_scope: boolean;
  state: MonitorState;
  consecutive_failures: number;
  last_rtt_ms: number | null;
  last_checked_at: string | null;
  added_by: string;
  added_at: string;
}

export interface MonitoringStatus {
  enabled: boolean;
  interval_seconds: number;
  failure_threshold: number;
  paused_reason: string | null;
  next_check_at: string | null;
  last_cycle: { ran: boolean; message: string; checked: number; reachable: number; at: string | null } | null;
  limits: { max_targets: number; min_interval_seconds: number };
  enable_phrase: string;
  targets: MonitorTargetInfo[];
  check_result?: { ran: boolean; message: string; checked: number; reachable: number };
}

export interface MetricPoint {
  at: string;
  reachable: number | null;
  rtt_ms: number | null;
}

export interface DeviceMetrics {
  hours: number;
  monitored: boolean;
  state: MonitorState | null;
  points: MetricPoint[];
}

export interface RetentionPolicy {
  observations_days: number | null;
  metrics_days: number | null;
  changes_days: number | null;
  scan_jobs_days: number | null;
  stale_devices_days: number | null;
  audit_days: number | null;
}

export interface RetentionInfo {
  policy: RetentionPolicy;
  last_run: { at: string; deleted: Record<string, number> } | null;
  notes: string;
}

export interface FieldSpec {
  key: string;
  label: string;
  kind: "text" | "secret" | "bool" | "number" | "choice" | "list";
  required: boolean;
  help: string;
  choices: string[];
  default: unknown;
}

export interface IntegrationKind {
  kind: string;
  title: string;
  description: string;
  api_versions: string[];
  default_endpoint: string | null;
  credential_fields: FieldSpec[];
  option_fields: FieldSpec[];
  probes_hotel_network: boolean;
  limitations: string[];
}

export interface Integration {
  id: string;
  kind: string;
  title: string;
  name: string;
  endpoint: string;
  api_version: string;
  options: Record<string, unknown>;
  ca_file: string | null;
  read_only_confirmed: boolean;
  enabled: boolean;
  verified_at: string | null;
  last_test: { ok: boolean; message: string; at: string } | null;
  last_collect: { ok: boolean; message?: string; complete?: boolean; warnings?: string[]; summary?: Record<string, number>; at: string } | null;
  credential_set: boolean;
  credential_updated_at: string | null;
  credential_fields: string[];
  protection: string;
  can_enable: boolean;
  missing_for_enable: string[];
}

export interface DeviceLocation {
  kind: "documented" | "estimated";
  floor_id: number;
  floor: string;
  building: string;
  via_ap?: string | null;
  observed_at?: string;
  note: string;
}

export interface SiteFloor {
  id: number;
  level: number;
  name: string;
  notes: string | null;
  infrastructure: { device_id: number; label: string; ip: string | null; assigned_by: string; assigned_at: string; notes: string | null }[];
  estimated_clients: { device_id: number; label: string; ip: string | null; via_ap: string | null; observed_at: string }[];
}

export interface Sites {
  buildings: { id: number; name: string; notes: string | null; floors: SiteFloor[] }[];
  assignable_devices: { id: number; label: string; ip: string | null; assigned: boolean }[];
  estimate_note: string;
}

// ---------------------------------------------------------------- 3D map

export interface LayoutRoom {
  id: string;
  floor: number; // floor level
  name: string;
  x: number;
  z: number;
  w: number;
  d: number;
  material: "wood" | "tile";
  assumed: boolean;
  opening?: { x: number; z: number; w: number; d: number };
  rects: { x: number; z: number; w: number; d: number }[];
}

export interface LayoutFurniture {
  room: string;
  type: string;
  x: number;
  z: number;
  w: number;
  d: number;
  h: number;
  rot?: number;
}

export interface WalkPoint {
  floor: number;
  x: number;
  z: number;
  stop?: string;
  dwell?: number;
}

export interface SceneLayout {
  house: { width: number; depth: number; wall_height: number; wall_thickness: number; storey_height: number };
  rooms: LayoutRoom[];
  walls: { floor: number; axis: "x" | "z"; at: number; from: number; to: number }[];
  doors: { floor: number; x: number; z: number; width: number }[];
  furniture: LayoutFurniture[];
  walk: WalkPoint[];
}

export type SceneStatus = "placed" | "tentative" | "floor_only" | "unplaced" | "roaming" | "unidentified" | "elsewhere";

export interface SceneDevice {
  id: number;
  ip: string | null;
  name: string;
  mac: string | null;
  mac_randomized: boolean;
  vendor: string | null;
  hostname: string | null;
  type: string;
  type_label: string;
  type_confidence: number;
  type_source: string;
  family: "network" | "computer" | "personal" | "media" | "unknown";
  category: "fixed" | "roaming" | "unidentified";
  status: SceneStatus;
  floor: number | null;
  floor_name: string | null;
  room: string | null;
  x: number | null;
  z: number | null;
  is_this_computer: boolean;
  last_seen: string;
  estimate: { floor: number; floor_name: string; observed_at: string } | null;
}

export interface SceneLink {
  id: number;
  source: number;
  target: number;
  relationship_type: RelationshipType;
  verification_state: VerificationState;
  confidence: number;
  evidence_source: string;
  observed_at: string;
}

export interface Scene3D {
  building: { id: number; name: string };
  floors: { id: number; level: number; name: string }[];
  layout: SceneLayout;
  layout_is_default: boolean;
  devices: SceneDevice[];
  trays: Record<"unplaced" | "floor_only" | "roaming" | "unidentified" | "elsewhere", number[]>;
  links: SceneLink[];
  meta: { last_scan: string | null; schematic_note: string; assumed_note: string; readings_note: string; links_note: string };
}

export interface LayoutSaveResult {
  saved: boolean;
  rooms: number;
  unplaced: number;
  placements_imported: number;
  placements_skipped?: number;
}

export interface AuditEvent {
  id: number;
  occurred_at: string;
  actor: string;
  action: string;
  target: string | null;
  outcome: "success" | "denied" | "error";
  details: Record<string, unknown>;
}
