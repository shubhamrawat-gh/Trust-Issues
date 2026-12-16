<div align="center">
  <img src="https://capsule-render.vercel.app/api?type=pulse&color=8E8E93&height=74&section=header" height="36" alt="" />
  <br />
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://capsule-render.vercel.app/api?type=blur&color=3A3A3C&height=104&text=TrustIssues&fontSize=48&fontColor=F5F5F7&fontAlignY=52" />
    <img src="https://capsule-render.vercel.app/api?type=blur&color=C7C7CC&height=104&text=TrustIssues&fontSize=48&fontColor=1D1D1F&fontAlignY=52" alt="TrustIssues" />
  </picture>
  <br />
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://readme-typing-svg.demolab.com?font=Inter&weight=400&size=15&duration=2200&pause=1200&color=8E8E93&center=false&vCenter=true&width=190&height=28&lines=Check+a+domain.;Check+a+URL+safely.;Check+an+IP+address.;Check+a+SHA-256+hash." />
    <img src="https://readme-typing-svg.demolab.com?font=Inter&weight=400&size=15&duration=2200&pause=1200&color=6E6E73&center=false&vCenter=true&width=190&height=28&lines=Check+a+domain.;Check+a+URL+safely.;Check+an+IP+address.;Check+a+SHA-256+hash." alt="Check a domain, URL, IP address, or SHA-256 hash." />
  </picture>
</div>

<p align="center">
  Live threat-intelligence triage for domains, URLs, public IPs, and SHA-256 hashes — without opening the destination.
</p>

<p align="center">
  <a href="#1-download">Download</a> &nbsp;·&nbsp;
  <a href="#2-environment-and-api-keys">API Keys</a> &nbsp;·&nbsp;
  <a href="#3-start-dev-server">Dev Server</a> &nbsp;·&nbsp;
  <a href="#4-use">Use</a>
</p>

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://capsule-render.vercel.app/api?type=rect&color=0:00000000,50:38383A,100:00000000&height=1" />
    <img src="https://capsule-render.vercel.app/api?type=rect&color=0:00000000,50:D2D2D7,100:00000000&height=1" alt="" />
  </picture>
</div>

<br />

### 1. Download

Requires **Node.js 22+** (24 LTS recommended) and **Python 3.11+** with `pip` and `venv`.

```bash
git clone https://github.com/shubhamrawat-gh/Trust-Issues.git
cd Trust-Issues
```

Or download and extract the repository ZIP from [GitHub](https://github.com/shubhamrawat-gh/Trust-Issues).

<br />

### 2. Environment and API Keys

Create your local `.env` from the template in the project root:

```bash
cp .env.example .env
```

*(On Windows Command Prompt, run `copy .env.example .env` — or let Step 3 create `.env` automatically on first run.)*

Open `.env` and add keys after `=`. Only one threat-intel key is needed to begin; unused keys and `DATABASE_URL` can stay blank.

| Key | Purpose | Requirement |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | Engine verdicts for domains, IPs, and SHA-256 hashes | Recommended |
| `ABUSECH_AUTH_KEY` | ThreatFox domains and MalwareBazaar hashes | Optional |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Safe Browsing checks on HTTPS homepages | Optional |
| `ABUSEIPDB_API_KEY` | IP abuse confidence and report counts | Optional |
| `IPINFO_TOKEN` | ASN, network, and country context | Optional |
| `OTX_KEY` | AlienVault OTX community pulse mentions | Optional |
| **Any AI Provider Key** | Plain-English summaries via OpenRouter, OpenAI, Gemini, etc. | Optional |

> Keep `ENABLE_LIVE=local` and `DAILY_CHECK_LIMIT=40` as-is for local checks. Restart the dev server after editing `.env`.

<br />

### 3. Start Dev Server

```bash
npm run dev
```

This creates `.venv`, installs dependencies automatically on first launch, and starts both services:

- **Interface:** [`http://127.0.0.1:8343`](http://127.0.0.1:8343)
- **Python API:** `http://127.0.0.1:8342`

Press <kbd>Ctrl</kbd> + <kbd>C</kbd> to stop.

<br />

### 4. Use

1. Open **[`http://127.0.0.1:8343`](http://127.0.0.1:8343)** in your browser.
2. Paste a **domain**, **HTTP(S) URL**, **public IP address**, or **SHA-256 hash**.
3. Press **Check** (or <kbd>Enter</kbd>) to view source coverage, priority score, and an optional AI explanation.
4. Print or save the report as a PDF directly from the page.

<br />

<details>
<summary>More — Production mode, Windows launcher, tests & shared quota</summary>

<br />

- **Production mode:** Run `npm start` (or double-click `Start-TrustIssues.cmd` on Windows) to build and serve on [`http://127.0.0.1:8341`](http://127.0.0.1:8341).
- **Unit tests:** Run `.venv\Scripts\python.exe -m pytest -q` on Windows (or `.venv/bin/python -m pytest -q` on macOS/Linux).
- **Shared quota (optional):** Apply `server/setup.sql` in Supabase PostgreSQL and set `DATABASE_URL` in `.env`. Without it, a local in-memory counter handles rate limits.

</details>

<br />

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://capsule-render.vercel.app/api?type=rect&color=0:00000000,50:38383A,100:00000000&height=1" />
    <img src="https://capsule-render.vercel.app/api?type=rect&color=0:00000000,50:D2D2D7,100:00000000&height=1" alt="" />
  </picture>
</div>
