import Evidence, { type EvidenceData } from "./Evidence";
import { useState } from "react";
import {
  ArrowLeft,
  Printer,
  CircleHelp,
  FileText,
  Sparkles,
  Globe2,
  Network,
  Fingerprint,
  ChevronDown,
} from "lucide-react";
export type Result = {
  favicon?: string;
  policy: string;
  drivers: string[];
  subject: string;
  scope: string;
  band: string;
  score: number | null;
  rule: number;
  answered: number;
  action: string;
  at: string;
  explanation: string;
  ai?: string | null;
  network?: string;
  rows: {
    name: string;
    status: string;
    answered: boolean;
    stale: boolean;
    signal: string;
    priority: number | null;
    details?: EvidenceData;
    counts?: { malicious: number; suspicious: number; harmless: number };
    fact: string;
    date: string | null;
  }[];
};

function SummaryText({ report }: { report: Result }) {
  const text = (report.ai || report.explanation).replace(/\s*\[E\d+\]/g, "");
  const services = /(Virus\s?Total|ThreatFox|(?:Google )?Safe Browsing|(?:AlienVault )?OTX|AlienVault|AbuseIPDB|MalwareBazaar|IPinfo)/gi;
  return text.split(services).map((part, index) =>
    index % 2 ? <strong key={index}>{part}</strong> : part,
  );
}

function SubjectIcon({ report }: { report: Result }) {
  const [failed, setFailed] = useState(false);
  if (report.scope === "IP address") return <Network />;
  if (report.scope === "File hash") return <Fingerprint />;
  if (!failed && report.favicon?.startsWith("data:image/png;base64,")) {
    return <img src={report.favicon} alt="" onError={() => setFailed(true)} />;
  }
  return <Globe2 />;
}

function Dial({ score }: { score: number | null }) {
  return (
    <div className="dial">
      <svg viewBox="0 0 180 180" fill="none" aria-hidden="true">
        <circle cx="90" cy="90" r="84" pathLength="100" stroke="currentColor"
          strokeWidth="6" strokeDasharray=".28 .72" opacity=".28" />
        <circle cx="90" cy="90" r="71" stroke="#e4e8e7" strokeWidth="10" />
        {!!score && (
          <circle className="scoreArc" cx="90" cy="90" r="71" pathLength="100"
            transform="rotate(-90 90 90)" stroke="currentColor" strokeLinecap="round"
            strokeWidth="10" strokeDasharray={score + " 100"} />
        )}
      </svg>
      <div>
        {score ?? "—"}
        <small>{score === null ? "Unscored" : "out of 100"}</small>
      </div>
    </div>
  );
}
function Findings({ r }: { r: Result }) {
  const vt = r.rows.find((row) => row.counts);
  const counts = vt?.details?.stats || vt?.counts;
  const verdicts = Object.entries(counts ?? {}).filter(
    ([key, n]) => n > 0 || ["malicious", "suspicious", "harmless"].includes(key),
  );
  const hasVerdicts = verdicts.some(([, count]) => count > 0);
  return (
    <section className="sheet findings">
      <div className="eyeline">
        {hasVerdicts ? "VirusTotal verdicts" : "Source coverage"}
        <span>
          {r.answered}/{r.rows.length} sources responded
        </span>
      </div>
      {hasVerdicts ? (
        <>
          <div className="segments" aria-hidden>
            {verdicts.map(([label, n]) => (
              <span key={label} className={label} style={{ flex: n }} />
            ))}
          </div>
          <div className="quantities">
            {verdicts.map(([label, n]) => (
              <div key={label}>
                <strong>{n}</strong>
                <span>
                  <i className={label} />
                  {label}
                </span>
              </div>
            ))}
          </div>
          <small>
            {vt?.stale ? "Outside the scoring window" : "Engine verdicts"}
            {vt?.date && " · " + vt.date}
          </small>
        </>
      ) : (
        <div className="coverage">
          {r.rows.map((row) => (
            <div key={row.name}>
              {row.name}
              <span>{row.status}</span>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
export default function Report({
  r,
  url,
  clear,
}: {
  r: Result;
  url: boolean;
  clear: () => void;
}) {
  const details = r.rows.find((row) => row.details)?.details;
  const drivers = r.rows.filter((_, i) => r.drivers.includes("E" + (i + 1)));
  return (
    <article className={"report level" + r.rule} aria-live="polite">
      <div className="toolbar actions">
        <button onClick={clear}>
          <ArrowLeft size={16} />
          New check
        </button>
        <button onClick={() => window.print()}>
          <Printer size={16} />
          Print report
        </button>
      </div>
      <div className="eyeline">
        {r.scope} report · {r.at.slice(0, 10)} · {r.at.slice(11, 16)} UTC
      </div>
      <h1 className={r.subject.length > 32 ? "subject digest" : "subject"}>
        <span className="subjectIcon" aria-hidden="true"><SubjectIcon report={r} /></span>
        <span>{r.subject}</span>
      </h1>
      {url && <p>Host only. The specific page was not checked.</p>}
      {r.network && <p><a href="https://ipinfo.io/" rel="noreferrer">IPinfo</a> · {r.network}</p>}
      <div className="summaryGrid">
        <section className="sheet verdict">
          <div>
            <div className="eyeline">Risk priority</div>
            <h2>{r.band}</h2>
            <p>{r.action}</p>
            {drivers.length > 0 && (
              <small>
                Based on {drivers.map((row) => row.name).join(" and ")}
              </small>
            )}
          </div>
          <Dial score={r.score} />
        </section>
        <Findings r={r} />
      </div>
      <section className={r.ai ? "interpret aiSummary" : "interpret"}>
        <h2>
          {r.ai ? <Sparkles size={21} /> : <FileText size={19} />}
          {r.policy === "Preview" ? "AI summary · Preview" : r.ai ? "AI summary" : "Report summary"}
        </h2>
        <div>
          {!r.ai && (
            <small>
              {r.answered ? "AI summary unavailable." : "No sources responded."}{" "}
              Showing the rule-based summary.
            </small>
          )}
          <p><SummaryText report={r} /></p>
        </div>
      </section>
      <h2>Source evidence</h2>
      <table>
        <thead>
          <tr>
            <th>Provider</th>
            <th>Finding</th>
            <th>Evidence</th>
            <th>Observed (UTC)</th>
          </tr>
        </thead>
        <tbody>
          {r.rows.map((row, i) => {
            const status = row.stale
              ? "Stale"
              : row.status !== "Report"
                ? row.status
                : (
                    {
                      strong: "Warning",
                      caution: "Caution",
                      negative: "Lower risk",
                    } as Record<string, string>
                  )[row.signal] || "Reported";
            return (
              <tr key={row.name} tabIndex={-1} id={"E" + (i + 1)}>
                <th scope="row">
                  <small>E{i + 1}</small> {row.name}
                </th>
                <td>
                  <span className={"flag " + (!row.stale ? row.signal : "")}>
                    {status}
                  </span>
                </td>
                <td>{row.fact}</td>
                <td>{row.date || "—"}</td>
              </tr>
            );
          })}
        </tbody>
      </table>
      {r.rows.some(
        (row) => row.name === "Safe Browsing" && row.status === "Report",
      ) && (
        <p>
          Advisory provided by{" "}
          <a href="https://safebrowsing.google.com/" rel="noreferrer">
            Google
          </a>
          . The HTTPS homepage may be dangerous. See <a href="https://developers.google.com/search/docs/monitor-debug/security/social-engineering" rel="noreferrer">deceptive sites</a> and <a href="https://developers.google.com/search/docs/monitor-debug/security/malware" rel="noreferrer">harmful software</a>.
        </p>
      )}
      {details && <Evidence data={details} />}
      <details>
        <summary>
          <CircleHelp size={16} />
          How to read this score
          <ChevronDown size={16} />
        </summary>
        {r.rows.map((row) => (
          <p key={row.name}>
            <strong>{row.name}</strong> ·{" "}
            {row.status === "Context" ? "Community mentions only" : row.priority === null
              ? row.stale
                ? "Outside the scoring window"
                : "No usable rating"
              : row.priority + " / 100"}
          </p>
        ))}
        <p>
          The highest current source priority sets the score. Sources can share
          data, so their scores are never added. This ranks urgency, not the
          probability of harm.
        </p>
        <p>
          VirusTotal uses the number and share of flagged verdicts. Suspicious
          votes carry half the weight of malicious ones. An exact current
          malware or Google threat listing scores 80. IP abuse confidence scales
          from 25 to 90 for positive findings.
        </p>
        <p>
          Low is below 25, Moderate starts at 25, High at 60 and Critical at 85.
          Low requires all scoring sources to respond, at least five harmless verdicts and no
          unresolved warnings. Reports older than 30 days are excluded.
          Insufficient evidence stays Unknown.
        </p>
        <small>
          Policy {r.policy} · Rule {r.rule}
        </small>
      </details>
    </article>
  );
}
