import { REL_LABELS, fmtTime, pct } from "../lib";
import type { EdgeDetail } from "../types";
import { Badge, DefList, EdgeStateBadge } from "./ui";

/** Explains why a connection is drawn: every evidence record behind it. */
export function EdgeDetailView({ edge }: { edge: EdgeDetail }) {
  return (
    <div>
      {edge.is_demo && <Badge tone="demo">Illustrative demo data</Badge>}
      <p>
        <strong>{edge.source_device.label}</strong> → <strong>{edge.target_device.label}</strong>
      </p>
      <DefList
        items={[
          ["Relationship", REL_LABELS[edge.relationship_type] ?? edge.relationship_type],
          ["Verification", <EdgeStateBadge state={edge.verification_state} />],
          ["Confidence", pct(edge.confidence)],
          ["Latest evidence source", edge.evidence_source],
          ["Last observed", fmtTime(edge.observed_at)],
          ["First observed", fmtTime(edge.first_observed)],
          ["Supporting / contradicting", `${edge.supporting_evidence} / ${edge.contradicting_evidence}`],
        ]}
      />
      <p className="muted">{edge.explanation}</p>
      <h3>Evidence records</h3>
      <ol className="evidence-list">
        {edge.evidence.map((ev) => (
          <li key={ev.id} className={ev.supports ? "" : "contradicts"}>
            <div>
              <Badge tone={ev.supports ? "ok" : "bad"}>{ev.supports ? "supports" : "contradicts"}</Badge> {ev.evidence_source} ·{" "}
              {fmtTime(ev.observed_at)}
              {ev.scan_job_id && (
                <>
                  {" "}
                  · <a href={`#/scans/${ev.scan_job_id}`}>scan #{ev.scan_job_id}</a>
                </>
              )}
            </div>
            {Object.keys(ev.details).length > 0 && (
              <dl className="kv">
                {Object.entries(ev.details).map(([k, v]) => (
                  <div key={k}>
                    <dt>{k}</dt>
                    <dd>{typeof v === "string" || typeof v === "number" ? String(v) : JSON.stringify(v)}</dd>
                  </div>
                ))}
              </dl>
            )}
          </li>
        ))}
      </ol>
    </div>
  );
}
