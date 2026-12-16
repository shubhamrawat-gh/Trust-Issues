import { useEffect, useRef, useState } from "react";
import {
  Plus,
  FileText,
  FileWarning,
  Bug,
  Link2Off,
  ShieldAlert,
} from "lucide-react";

const flows = [
  [Bug, "Malware", "Engine verdicts"],
  [Link2Off, "Phishing link", "Domain report"],
  [FileWarning, "Suspicious file", "Hash report"],
  [ShieldAlert, "IP abuse", "Abuse history"],
] as const;

// Keep adjacent cards in separate bands. Choose a new height only offscreen.
const delays = [-1.8, -6, -9.8, -14.1];
function placePair(figure: HTMLElement, index: number) {
  const direction = index % 2 ? 1 : -1;
  const lane = String(direction * (0.38 + Math.random() * 0.62));
  figure
    .querySelectorAll<HTMLElement>(`.pass:nth-child(${index + 1})`)
    .forEach((card) => {
      card.style.setProperty("--lane", lane);
    });
}

function Filter() {
  const [visible, setVisible] = useState(false);
  const figure = useRef<HTMLElement>(null);
  useEffect(() => {
    flows.forEach((_, index) => placePair(figure.current!, index));
    const observer = new IntersectionObserver(([entry]) =>
      setVisible(entry.isIntersecting),
    );
    observer.observe(figure.current!);
    return () => observer.disconnect();
  }, []);
  return (
    <figure ref={figure} className="signal" data-stop={!visible}>
      <figcaption className="flowTitle">
        <span>Threat signals</span>
        <span>Evidence report</span>
      </figcaption>
      {[false, true].map((output) => (
        <div
          key={String(output)}
          className={output ? "flow output" : "flow incoming"}
          aria-hidden
        >
          <div className="trace">
            {!output &&
              Array.from({ length: 145 }, (_, i) => {
                const spike = Math.pow(
                  Math.abs(Math.sin(i * 0.087) * Math.cos(i * 0.23)),
                  3,
                );
                return (
                  <span
                    key={i}
                    style={{
                      height: 6 + spike * 88 + Math.sin(i * 12) ** 2 * 14 + "%",
                      animationDelay: -i * 0.13 + "s",
                    }}
                  />
                );
              })}
          </div>
          <div className="conveyor">
            {flows.map(([Icon, label, report], i) => (
              <div
                key={label}
                className="pass"
                style={{ animationDelay: delays[i] + "s" }}
                onAnimationIteration={output ? undefined : () => placePair(figure.current!, i)}
              >
                <span>
                  {output ? <FileText size={17} /> : <Icon size={17} />}
                  {output ? report : label}
                </span>
              </div>
            ))}
          </div>
        </div>
      ))}
    </figure>
  );
}

export default function Guide({
  routes,
  hasAi,
}: {
  routes: Record<string, string[]>;
  hasAi: boolean;
}) {
  const topics = [
    [
      "URLs and domains",
      "For links, only the host leaves your browser. Paths, queries and fragments stay private. A host report cannot verify an individual page.",
      routes.domains,
    ],
    [
      "IP addresses",
      "Check a public IPv4 or IPv6 address for abuse reports. Network details give context and do not affect the risk score.",
      routes.ip_addresses,
    ],
    [
      "File hashes",
      "Paste a SHA-256 fingerprint to look up existing reports. Your file stays on your device.",
      routes.files,
    ],
  ] as const;
  return (
    <>
      <Filter />
      <section className="wrap guide">
        <div>
          <h2>What gets checked?</h2>
          <p>
            Check sends the host, IP address or hash to the listed providers.
            They may log it.
          </p>
        </div>
        <div>
          {topics.map(([name, body, list], i) => (
            <details key={name} open={i === 0}>
              <summary>
                {name}
                <Plus size={18} />
              </summary>
              <p>{body}</p>
              <small>{list?.join("  ·  ") || "No providers available"}</small>
            </details>
          ))}
          {hasAi && (
            <details>
              <summary>
                Gemini explanations
                <Plus size={18} />
              </summary>
              <p>
                Gemini automatically explains each report using provider
                names, verdict counts and report status. Your input stays out
                of the AI request. TrustIssues calculates the score
                separately.
              </p>
            </details>
          )}
        </div>
      </section>
    </>
  );
}
