import { useEffect, useState } from "react";
import { Dialog, Heading, Label, Modal, Radio, RadioGroup } from "react-aria-components";
import { ApiError, api } from "../api";
import { navigate } from "../lib";
import type { NetInterface } from "../types";
import { Button, DefList, ErrorBox, Loading, Mono, Notice } from "./ui";

/**
 * One-click discovery of the network this computer is connected to.
 * The backend approves that directly attached network automatically (audited);
 * nothing runs until "Scan now" is pressed.
 */
export function QuickDiscover({ label = "Discover devices" }: { label?: string }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <Button variant="primary" onPress={() => setOpen(true)}>{label}</Button>
      {open && <DiscoverDialog onClose={() => setOpen(false)} />}
    </>
  );
}

const key = (i: NetInterface) => `${i.name}|${i.address}`;

function DiscoverDialog({ onClose }: { onClose: () => void }) {
  const [loading, setLoading] = useState(true);
  const [starting, setStarting] = useState(false);
  const [ifaces, setIfaces] = useState<NetInterface[]>([]);
  const [selected, setSelected] = useState("");
  const [nmapFound, setNmapFound] = useState(true);
  const [error, setError] = useState<ApiError>();

  useEffect(() => {
    let alive = true;
    Promise.all([api.interfaces(), api.status()])
      .then(([list, status]) => {
        if (!alive) return;
        const usable = list.filter((i) => i.is_up && i.proposed_target);
        setIfaces(usable);
        if (usable[0]) setSelected(key(usable[0]));
        setNmapFound(status.nmap.found);
      })
      .catch((e) => alive && setError(e as ApiError))
      .finally(() => alive && setLoading(false));
    return () => {
      alive = false;
    };
  }, []);

  const chosen = ifaces.find((i) => key(i) === selected);
  const target = chosen?.proposed_target;

  async function start() {
    setStarting(true);
    setError(undefined);
    try {
      const job = await api.discover({ interface: selected || undefined });
      onClose();
      navigate(`/scans/${job.id}`);
    } catch (e) {
      setError(e as ApiError);
      setStarting(false);
    }
  }

  return (
    <Modal isOpen isDismissable onOpenChange={(o) => !o && onClose()} className="modal">
      <Dialog className="dialog dialog-wide">
        <Heading slot="title">Discover devices</Heading>
        {loading && <Loading label="Finding this computer's network…" />}
        {!loading && ifaces.length === 0 && !error && (
          <Notice tone="warn">No connected private network was found on this computer.</Notice>
        )}
        {ifaces.length > 1 && (
          <RadioGroup value={selected} onChange={setSelected} className="radios">
            <Label>Network</Label>
            {ifaces.map((i) => (
              <Radio key={key(i)} value={key(i)}>{i.name}: {i.proposed_target}</Radio>
            ))}
          </RadioGroup>
        )}
        {chosen && target && (
          <>
            <DefList
              items={[
                ["Network", <Mono>{target}</Mono>],
                ["Addresses", 2 ** (32 - Number(target.split("/")[1]))],
                ["Connected via", `${chosen.name} (${chosen.address})`],
                ["Scan type", "Host discovery (ping only, no port scan)"],
              ]}
            />
            {chosen.proposal_notes
              .filter((n) => n.includes("exceeds"))
              .map((n) => <p key={n} className="muted small">{n}</p>)}
            <p className="muted small">Scans only the network this computer is connected to.</p>
          </>
        )}
        {!nmapFound && (
          <Notice tone="warn">Nmap is not installed. Install it from nmap.org, then restart SPECTR.</Notice>
        )}
        <ErrorBox error={error} />
        <div className="dialog-actions">
          <Button onPress={onClose}>Cancel</Button>
          <Button variant="primary" isDisabled={!target || !nmapFound || starting} onPress={start}>
            {starting ? "Starting…" : "Scan now"}
          </Button>
        </div>
      </Dialog>
    </Modal>
  );
}
