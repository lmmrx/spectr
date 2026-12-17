import { useState, type FormEvent } from "react";
import { Checkbox, Dialog, Heading, Input, Label, Modal, TextField } from "react-aria-components";
import { ApiError, api } from "../api";
import { Badge, Button, Card, DefList, Empty, ErrorBox, Loading, Mono, Notice, PageHeader } from "../components/ui";
import { fmtTime, useApi } from "../lib";
import type { FieldSpec, Integration, IntegrationKind } from "../types";

export function IntegrationsPage() {
  const data = useApi(() => api.integrations(), []);
  const kinds = data.data?.kinds ?? [];
  return (
    <>
      <PageHeader
        title="Integrations"
        intro="Optional, read-only connections to Cisco controllers and switches. SPECTR works fully without them."
      />
      <Notice>
        {data.data?.notice ?? "Integrations are read-only."} Each integration stays off until its product, API version, endpoint,
        credentials and a successful connection test are in place, and you confirm the account is read-only. Data is collected only
        when you press “Collect now”.
      </Notice>
      <ErrorBox error={data.error} />
      {!data.data && !data.error && <Loading />}
      {data.data && (
        <>
          {data.data.items.length === 0 && <Empty title="No integrations configured" />}
          {data.data.items.map((i) => (
            <IntegrationCard key={i.id} item={i} kind={kinds.find((k) => k.kind === i.kind)} onChange={data.reload} />
          ))}
          <AddIntegration kinds={kinds} onDone={data.reload} />
        </>
      )}
    </>
  );
}

function OptionInputs({ fields, values, onChange }: { fields: FieldSpec[]; values: Record<string, unknown>; onChange: (v: Record<string, unknown>) => void }) {
  return (
    <>
      {fields.map((f) =>
        f.kind === "bool" ? (
          <Checkbox key={f.key} className="checkbox" isSelected={!!values[f.key]} onChange={(v) => onChange({ ...values, [f.key]: v })}>
            <span className="box" aria-hidden="true" />
            <span>
              {f.label}
              {f.help && <span className="muted small"> — {f.help}</span>}
            </span>
          </Checkbox>
        ) : (
          <TextField
            key={f.key}
            value={values[f.key] === undefined || values[f.key] === null ? "" : Array.isArray(values[f.key]) ? (values[f.key] as string[]).join(", ") : String(values[f.key])}
            onChange={(v) => onChange({ ...values, [f.key]: f.kind === "number" ? (v === "" ? null : Number(v)) : v })}
            isRequired={f.required}
          >
            <Label>{f.label}</Label>
            <Input inputMode={f.kind === "number" ? "numeric" : undefined} autoComplete="off" spellCheck={false} />
            {f.help && <p className="muted small">{f.help}</p>}
          </TextField>
        ),
      )}
    </>
  );
}

function defaults(kind?: IntegrationKind): Record<string, unknown> {
  return Object.fromEntries((kind?.option_fields ?? []).filter((f) => f.default !== null).map((f) => [f.key, f.default]));
}

function AddIntegration({ kinds, onDone }: { kinds: IntegrationKind[]; onDone: () => void }) {
  const [kindKey, setKindKey] = useState("");
  const kind = kinds.find((k) => k.kind === kindKey);
  const [name, setName] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [version, setVersion] = useState("");
  const [options, setOptions] = useState<Record<string, unknown>>({});
  const [ca, setCa] = useState("");
  const [error, setError] = useState<ApiError>();

  function choose(k: string) {
    const kd = kinds.find((x) => x.kind === k);
    setKindKey(k);
    setEndpoint(kd?.default_endpoint ?? "");
    setVersion(kd?.api_versions[0] ?? "");
    setOptions(defaults(kd));
    setName(kd?.title ?? "");
    setError(undefined);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(undefined);
    try {
      await api.createIntegration({ kind: kindKey, name, endpoint, api_version: version, options, ca_file: ca || null });
      setKindKey("");
      onDone();
    } catch (err) {
      setError(err as ApiError);
    }
  }

  return (
    <Card title="Add an integration">
      <label className="field-label" htmlFor="int-kind">Product</label>
      <select id="int-kind" className="select" value={kindKey} onChange={(e) => choose(e.target.value)}>
        <option value="">Choose the exact product you have…</option>
        {kinds.map((k) => <option key={k.kind} value={k.kind}>{k.title}</option>)}
      </select>
      {kind && (
        <form className="form" onSubmit={submit} style={{ marginTop: "1rem" }}>
          <p>{kind.description}</p>
          {kind.probes_hotel_network && (
            <Notice tone="warn">This integration sends SNMP packets to a hotel device. Its address must be inside an approved scope.</Notice>
          )}
          <ul className="muted small">{kind.limitations.map((l) => <li key={l}>{l}</li>)}</ul>
          <TextField value={name} onChange={setName} isRequired maxLength={80}>
            <Label>Name</Label>
            <Input />
          </TextField>
          <TextField value={endpoint} onChange={setEndpoint} isRequired>
            <Label>{kind.kind === "snmp_lldp_cdp" ? "Switch IPv4 address" : "Endpoint (https://…)"}</Label>
            <Input autoComplete="off" spellCheck={false} />
          </TextField>
          <div>
            <label className="field-label" htmlFor="int-ver">API version</label>
            <select id="int-ver" className="select" value={version} onChange={(e) => setVersion(e.target.value)}>
              {kind.api_versions.map((v) => <option key={v} value={v}>{v}</option>)}
            </select>
          </div>
          <OptionInputs fields={kind.option_fields} values={options} onChange={setOptions} />
          {kind.kind !== "snmp_lldp_cdp" && (
            <TextField value={ca} onChange={setCa}>
              <Label>Private CA certificate file (optional)</Label>
              <Input placeholder="C:\certs\hotel-ca.pem" autoComplete="off" spellCheck={false} />
              <p className="muted small">Only needed if the controller uses a private certificate. Verification can't be turned off.</p>
            </TextField>
          )}
          <ErrorBox error={error} />
          <Button type="submit" variant="primary">Save (stays disabled)</Button>
        </form>
      )}
    </Card>
  );
}

function IntegrationCard({ item: i, kind, onChange }: { item: Integration; kind?: IntegrationKind; onChange: () => void }) {
  const [error, setError] = useState<ApiError>();
  const [busy, setBusy] = useState(false);
  const [dialog, setDialog] = useState<"creds" | "enable" | "delete" | null>(null);

  async function act(fn: () => Promise<unknown>) {
    setBusy(true);
    setError(undefined);
    try {
      await fn();
      onChange();
    } catch (e) {
      setError(e as ApiError);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card
      title={
        <>
          {i.name}
          <Badge tone={i.enabled ? "ok" : "neutral"}>{i.enabled ? "enabled" : "disabled"}</Badge>
          <Badge tone={i.credential_set ? "ok" : "warn"}>{i.credential_set ? "credentials set" : "no credentials"}</Badge>
          <Badge tone={i.verified_at ? "ok" : "warn"}>{i.verified_at ? "connection tested" : "not tested"}</Badge>
        </>
      }
    >
      <DefList
        items={[
          ["Product", i.title],
          ["Endpoint", <Mono>{i.endpoint}</Mono>],
          ["API version", i.api_version],
          ["Credentials", i.credential_set ? `Stored (${i.protection}), changed ${fmtTime(i.credential_updated_at)}` : "None"],
          ["Last test", i.last_test ? `${i.last_test.ok ? "OK" : "Failed"}: ${i.last_test.message} (${fmtTime(i.last_test.at)})` : "—"],
        ]}
      />
      {!i.enabled && i.missing_for_enable.length > 0 && (
        <p className="muted small">Before enabling: {i.missing_for_enable.join(", ")}.</p>
      )}
      {i.last_collect && <CollectSummary c={i.last_collect} />}
      <div className="button-row">
        <Button isDisabled={busy} onPress={() => setDialog("creds")}>{i.credential_set ? "Replace credentials…" : "Add credentials…"}</Button>
        {i.credential_set && <Button isDisabled={busy} onPress={() => act(() => api.deleteCredentials(i.id))}>Remove credentials</Button>}
        <Button isDisabled={busy || !i.credential_set} onPress={() => act(() => api.testIntegration(i.id))}>Test connection</Button>
        {i.enabled ? (
          <>
            <Button variant="primary" isDisabled={busy} onPress={() => act(() => api.collectIntegration(i.id))}>Collect now</Button>
            <Button isDisabled={busy} onPress={() => act(() => api.disableIntegration(i.id))}>Disable</Button>
          </>
        ) : (
          <Button variant="primary" isDisabled={busy || !i.credential_set || !i.verified_at} onPress={() => setDialog("enable")}>Enable…</Button>
        )}
        <Button variant="danger" isDisabled={busy} onPress={() => setDialog("delete")}>Delete…</Button>
      </div>
      {busy && <p role="status" className="muted small">Working…</p>}
      <ErrorBox error={error} />
      {dialog === "creds" && kind && <CredentialsDialog item={i} kind={kind} onClose={() => setDialog(null)} onDone={() => { setDialog(null); onChange(); }} />}
      {dialog === "enable" && <EnableDialog item={i} onClose={() => setDialog(null)} onDone={() => { setDialog(null); onChange(); }} />}
      {dialog === "delete" && (
        <Modal isOpen isDismissable onOpenChange={(o) => !o && setDialog(null)} className="modal">
          <Dialog className="dialog">
            <Heading slot="title">Delete “{i.name}”?</Heading>
            <p>The configuration and its stored credentials are removed. Inventory and evidence already collected are kept.</p>
            <div className="dialog-actions">
              <Button onPress={() => setDialog(null)}>Cancel</Button>
              <Button variant="danger" onPress={() => act(() => api.deleteIntegration(i.id)).then(() => setDialog(null))}>Delete</Button>
            </div>
          </Dialog>
        </Modal>
      )}
    </Card>
  );
}

const SUMMARY_LABELS: Record<string, string> = {
  infrastructure: "Infrastructure devices",
  clients: "Clients",
  associations: "Client–AP associations",
  contradictions: "Associations now contradicted",
  links: "LLDP/CDP links",
  unmatched_neighbors: "Neighbours not matched (not drawn)",
  skipped_outside_scope: "Skipped: outside approved scopes",
  skipped_no_mac: "Skipped: no MAC address",
};

function CollectSummary({ c }: { c: NonNullable<Integration["last_collect"]> }) {
  return (
    <div className="collect-summary">
      <h3>Last collection · {fmtTime(c.at)}</h3>
      {!c.ok && <ErrorBox>{c.message}</ErrorBox>}
      {c.summary && (
        <ul className="summary-list">
          {Object.entries(c.summary).map(([k, v]) => (
            <li key={k}><span>{SUMMARY_LABELS[k] ?? k}</span><strong>{v}</strong></li>
          ))}
        </ul>
      )}
      {c.complete === false && <Notice tone="warn">Collection was incomplete. Some data could not be read.</Notice>}
      {c.warnings && c.warnings.length > 0 && <ul className="muted small">{c.warnings.map((w, n) => <li key={n}>{w}</li>)}</ul>}
    </div>
  );
}

function CredentialsDialog({ item, kind, onClose, onDone }: { item: Integration; kind: IntegrationKind; onClose: () => void; onDone: () => void }) {
  const [values, setValues] = useState<Record<string, string>>({});
  const [error, setError] = useState<ApiError>();
  const fields = kind.credential_fields.filter((f) =>
    kind.kind !== "snmp_lldp_cdp" ? true : item.api_version.startsWith("SNMPv2c") ? f.key === "community" : f.key !== "community",
  );
  const ready = fields.filter((f) => f.required || kind.kind === "snmp_lldp_cdp").every((f) => (values[f.key] ?? "").length > 0);
  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog">
        <Heading slot="title">{item.credential_set ? "Replace" : "Add"} credentials for {item.name}</Heading>
        <p className="small">
          Use a dedicated, read-only account for SPECTR. Values are stored encrypted outside the inventory database, are never shown
          again, and are never logged. Saving new credentials disables the integration until it is tested again.
        </p>
        {item.api_version.startsWith("SNMPv2c") && <Notice tone="warn">SNMPv2c sends the community string unencrypted. Prefer SNMPv3.</Notice>}
        {fields.map((f) => (
          <TextField key={f.key} value={values[f.key] ?? ""} onChange={(v) => setValues({ ...values, [f.key]: v })} type="password">
            <Label>{f.label}</Label>
            <Input autoComplete="new-password" spellCheck={false} />
          </TextField>
        ))}
        <ErrorBox error={error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button
            variant="primary"
            isDisabled={!ready}
            onPress={async () => {
              try {
                await api.setCredentials(item.id, values);
                setValues({});
                onDone();
              } catch (e) {
                setError(e as ApiError);
              }
            }}
          >
            Save credentials
          </Button>
        </div>
      </Dialog>
    </Modal>
  );
}

function EnableDialog({ item, onClose, onDone }: { item: Integration; onClose: () => void; onDone: () => void }) {
  const [confirmed, setConfirmed] = useState(item.read_only_confirmed);
  const [error, setError] = useState<ApiError>();
  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog">
        <Heading slot="title">Enable {item.name}?</Heading>
        <p>
          SPECTR will only read from <Mono>{item.endpoint}</Mono> when you press “Collect now”. It never changes wireless settings,
          clients, VLANs, firewall rules or any other configuration.
        </p>
        <Checkbox className="checkbox" isSelected={confirmed} onChange={setConfirmed}>
          <span className="box" aria-hidden="true" />I confirm the account used by SPECTR has read-only permissions.
        </Checkbox>
        <ErrorBox error={error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button
            variant="primary"
            isDisabled={!confirmed}
            onPress={async () => {
              try {
                await api.enableIntegration(item.id, true);
                onDone();
              } catch (e) {
                setError(e as ApiError);
              }
            }}
          >
            Enable
          </Button>
        </div>
      </Dialog>
    </Modal>
  );
}
