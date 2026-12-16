"use client";
import { useState, useEffect, useRef } from "react";
import { ArrowLeft, ArrowRight, Link2 } from "lucide-react";
import Guide from "./Signal";
import ScanGlobe from "./ScanGlobe";
import Report, { type Result } from "./Report";

// Animate the placeholder only. The input's value and accessible name remain stable.
const hints = ["domain", "IP address", "URL", "file hash"];
function useHint(active: boolean) {
  const [hint, setHint] = useState("Check domain");
  useEffect(() => {
    const reduced = matchMedia("(prefers-reduced-motion: reduce)");
    let timer: number;
    function start() {
      clearTimeout(timer);
      setHint("Check domain");
      if (reduced.matches || !active) return;
      let index = 0,
        length = hints[0].length,
        deleting = true;
      function tick() {
        length += deleting ? -1 : 1;
        setHint("Check " + hints[index].slice(0, length));
        let delay = deleting ? 53 : 90;
        if (!length) {
          index = (index + 1) % hints.length;
          deleting = false;
          delay = 190;
        } else if (length === hints[index].length) {
          deleting = true;
          delay = 1750;
        }
        timer = window.setTimeout(tick, delay);
      }
      timer = window.setTimeout(tick, 1750);
    }
    start();
    reduced.addEventListener("change", start);
    return () => {
      clearTimeout(timer);
      reduced.removeEventListener("change", start);
    };
  }, [active]);
  return hint;
}

type Scan = { target: string; providers: string[] };

function Scanning({ scan, back }: { scan: Scan; back: () => void }) {
  const [seconds, setSeconds] = useState(0);
  useEffect(() => {
    const start = performance.now();
    const timer = window.setInterval(() => {
      setSeconds(Math.floor((performance.now() - start) / 1000));
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  return (
    <article className="scanning">
      <button className="scanBack" onClick={back}>
        <ArrowLeft size={16} /> Back
      </button>
      <section className="scanStage" role="status">
        <ScanGlobe />
        <h1 className={scan.target.length > 32 ? "digest" : undefined}>{scan.target}</h1>
        <p>
          <span>Scanning for threats…</span>
          <time aria-hidden="true">{seconds}s</time>
        </p>
        <small>{scan.providers.join(" · ")}</small>
      </section>
    </article>
  );
}

export default function Page() {
  const [input, setInput] = useState("");
  const [focused, setFocused] = useState(false);
  const [routes, setRoutes] = useState<Record<string, string[]>>({});
  const [hasAi, setHasAi] = useState(false);
  const [error, setError] = useState("");
  const [scan, setScan] = useState<Scan | null>(null);
  const busy = !!scan;
  const [result, setResult] = useState<Result | null>(null);
  const hint = useHint(!focused && !input && !result && !busy);
  const ref = useRef<HTMLInputElement>(null),
    seq = useRef(0);
  useEffect(() => {
    const controller = new AbortController();
    fetch("/api/config", { signal: controller.signal })
      .then((response) => response.ok ? response.json() : null)
      .then((config) => {
        if (config?.live) {
          setRoutes(config.routes);
          setHasAi(config.ai);
        }
      })
      .catch(() => {}); // Retry on submission if startup is slow.
    return () => controller.abort();
  }, []);

  function reset() {
    seq.current++;
    setScan(null);

    setInput("");
    setError("");
    setResult(null);
  }
  async function run(target: string) {
    const kind = /^[a-f\d]{64}$/.test(target)
      ? "files"
      : target.includes(":") || /^[\d.]+$/.test(target)
        ? "ip_addresses"
        : "domains";
    const ticket = ++seq.current;
    setScan({
      target,
      providers: routes[kind] ?? [],
    });
    window.scrollTo(0, 0);
    setError("");
    setResult(null);
    try {
      let recipients = routes[kind];
      if (!recipients) {
        const config = await fetch("/api/config");
        if (!config.ok) throw Error("Live checks unavailable. Refresh to retry.");
        const data = await config.json();
        if (ticket !== seq.current) return;
        if (!data.live) throw Error("Live checks are unavailable.");
        setRoutes(data.routes);
        setHasAi(data.ai);
        recipients = data.routes[kind];
        setScan((s) => s && { ...s, providers: recipients ?? [] });
      }
      if (!recipients?.length) throw Error("No providers available for this indicator.");
      const response = await fetch("/api/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ value: target, recipients, ai: true }),
      });
      if (response.status === 429) {
        const wait = response.headers.get("Retry-After");
        throw Error(wait
          ? `Another check just started. Try again in ${wait} seconds.`
          : "Daily check limit reached. Try again after midnight UTC.");
      }
      if (!response.ok)
        throw Error(
          response.status === 400
              ? "Only a public host or SHA-256 is eligible."
              : "Check unavailable. Try again later.",
        );
      const data = await response.json();
      if (ticket === seq.current) {
        setResult(data);
        window.scrollTo(0, 0);

      }
    } catch (e) {
      if (ticket === seq.current)
        setError(e instanceof Error ? e.message : "Check unavailable");
    } finally {
      if (ticket === seq.current) setScan(null);
    }
  }
  function submit() {
    if (busy) return;
    const v = input.trim();
    if (!v) return setError("Enter a URL, domain, IP address or SHA-256 hash.");
    let target = v.toLowerCase();
    if (/^https?:\/\//i.test(v)) {
      try {
        const url = new URL(v);
        if (url.username || url.password) throw Error();
        target = url.hostname.replace(/^\[|\]$/g, "");
      } catch {
        return setError("Use a valid HTTP or HTTPS link without credentials.");
      }
    } else if (
      !/^[a-f0-9]{64}$/i.test(v) &&
      !/^[a-z0-9.-]+\.[a-z]{2,}$/i.test(v) &&
      !/^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(v) &&
      !(/^[a-f0-9:]+$/i.test(v) && v.includes(":"))
    ) {
      return setError(
        "Enter one domain, IP, HTTP(S) URL or 64-character SHA-256 hash.",
      );
    }
    return run(target);
  }
  return (
    <>
      <header>
        <div className="wrap nav">
          <button
            className="brand"
            aria-label="TrustIssues"
            onClick={() => reset()}
          >
            <img
              src="/trustissues.svg"
              width="164"
              height="17"
              alt="TrustIssues"
            />
          </button>
          <a
            className="githubLink"
            href="https://github.com/shubhamrawat-gh/Trust-Issues"
            target="_blank"
            rel="noopener noreferrer"
            aria-label="Open TrustIssues on GitHub in a new tab"
            title="View on GitHub"
          >
            <img src="/github.svg" width="24" height="24" alt="" />
          </a>
        </div>
      </header>
      <main className={result || scan ? "wrap" : undefined}>
        {scan ? (
          <Scanning scan={scan} back={reset} />
        ) : result ? (
          <Report
            r={result}
            url={/^https?:/i.test(input.trim())}
            clear={() => {
              reset();
              window.scrollTo(0, 0);
              requestAnimationFrame(() =>
                ref.current?.focus({ preventScroll: true }),
              );
            }}
          />
        ) : (
          <>
            <section className="wrap hero">
              <article>
                <h1>
                  Check a suspicious
                  <br />
                  link or address.
                </h1>
                <p className="intro">
                  Review threat reports for a URL, domain, IP address or file
                  hash without opening the destination.
                </p>
                <form
                  onSubmit={(e) => {
                    e.preventDefault();
                    if (
                      !window.matchMedia("(prefers-reduced-motion: reduce)")
                        .matches
                    ) {
                      const button = e.currentTarget.querySelector("button");
                      button?.animate(
                        [
                          { transform: "scale(.94)" },
                          { transform: "scale(1.035)", offset: 0.6 },
                          { transform: "scale(1)" },
                        ],
                        { duration: 270, easing: "ease-out" },
                      );
                      button?.querySelector("svg")?.animate(
                        [
                          { transform: "translateX(0)" },
                          {
                            transform: "translateX(7px)",
                            opacity: 0,
                            offset: 0.4,
                          },
                          {
                            transform: "translateX(-6px)",
                            opacity: 0,
                            offset: 0.41,
                          },
                          { transform: "translateX(0)" },
                        ],
                        { duration: 260 },
                      );
                    }
                    submit();
                  }}
                >
                  <div className="entry">
                    <Link2 size={21} />
                    <input
                      autoComplete="off"
                      spellCheck={false}
                      ref={ref}
                      aria-label="URL, domain, IP address or file hash"
                      placeholder={focused ? "Paste an indicator" : hint}
                      onFocus={() => setFocused(true)}
                      onBlur={() => setFocused(false)}
                      value={input}
                      onChange={(e) => {
                        setInput(e.target.value);
                        setError("");
                      }}
                    />
                    <button className="black">
                      Check
                      <ArrowRight size={18} />
                    </button>
                  </div>
                  {error && (
                    <p className="warn" role="alert">
                      {error}
                    </p>
                  )}
                </form>
              </article>
            </section>
            <Guide routes={routes} hasAi={hasAi} />
          </>
        )}
      </main>
    </>
  );
}
