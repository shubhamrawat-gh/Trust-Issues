<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://capsule-render.vercel.app/api?type=transparent&height=84&text=TrustIssues&fontSize=48&fontColor=F5F5F7&fontAlignY=52&animation=fadeIn" />
    <img src="https://capsule-render.vercel.app/api?type=transparent&height=84&text=TrustIssues&fontSize=48&fontColor=1D1D1F&fontAlignY=52&animation=fadeIn" alt="TrustIssues" />
  </picture>
  <br />
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://readme-typing-svg.demolab.com?font=Inter&weight=400&size=15&duration=2200&pause=1200&color=8E8E93&center=true&vCenter=true&width=420&height=28&lines=Check+a+domain.;Check+a+URL+without+opening+it.;Check+an+IP+address.;Check+a+SHA-256+hash." />
    <img src="https://readme-typing-svg.demolab.com?font=Inter&weight=400&size=15&duration=2200&pause=1200&color=6E6E73&center=true&vCenter=true&width=420&height=28&lines=Check+a+domain.;Check+a+URL+without+opening+it.;Check+an+IP+address.;Check+a+SHA-256+hash." alt="Check a domain, URL, IP address, or SHA-256 hash." />
  </picture>
</div>

<p align="center">
  Check a domain, URL, IP address, or SHA-256 hash without opening the link.
</p>

<p align="center">
  <a href="https://ti.shubhamrawat.me"><strong>ti.shubhamrawat.me</strong></a> &nbsp;·&nbsp;
  <a href="#1-download">Download</a> &nbsp;·&nbsp;
  <a href="#2-environment-and-api-keys">API Keys</a> &nbsp;·&nbsp;
  <a href="#3-start-dev-server">Dev Server</a> &nbsp;·&nbsp;
  <a href="#4-use">Use</a>
</p>

---

### 1. Download

Needs **Node.js 22+** and **Python 3.11+** (with `pip` and `venv`).

```bash
git clone https://github.com/shubhamrawat-gh/Trust-Issues.git
cd Trust-Issues
```

Or download and extract the ZIP from [GitHub](https://github.com/shubhamrawat-gh/Trust-Issues).

### 2. Environment and API Keys

Copy `.env.example` to `.env`:

```bash
cp .env.example .env
```

On Windows Command Prompt, run `copy .env.example .env`. Step 3 also creates `.env` on first run if missing.

Open `.env` and add keys after `=`. One threat-intel key is enough to start; leave unused keys and `DATABASE_URL` blank.

| Key | What it checks | Needed |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | Domains, IPs, and SHA-256 hashes | Recommended |
| `ABUSECH_AUTH_KEY` | ThreatFox domains and MalwareBazaar hashes | Optional |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Safe Browsing homepage checks | Optional |
| `ABUSEIPDB_API_KEY` | IP abuse reports | Optional |
| `IPINFO_TOKEN` | Network and country context | Optional |
| `OTX_KEY` | AlienVault OTX mentions | Optional |
| **Any AI Provider Key** | Report summaries (OpenRouter, OpenAI, Gemini, etc.) | Optional |

Keep `ENABLE_LIVE=local` and `DAILY_CHECK_LIMIT=40` as set in `.env.example`. Restart the server after changing `.env`.

### 3. Start Dev Server

```bash
npm run dev
```

Sets up `.venv`, installs dependencies on first run, and starts:

- App: [`http://127.0.0.1:8343`](http://127.0.0.1:8343)
- API: `http://127.0.0.1:8342`

Press <kbd>Ctrl</kbd> + <kbd>C</kbd> to stop.

### 4. Use

1. Open [`http://127.0.0.1:8343`](http://127.0.0.1:8343).
2. Enter a **domain**, **HTTP(S) URL**, **public IP**, or **SHA-256 hash**.
3. Press **Check** or <kbd>Enter</kbd> to view source coverage and risk score.
4. Print or save the report as a PDF from the page.

<details>
<summary>Production mode, Windows launcher, tests, and shared quota</summary>

- **Production mode:** Run `npm start` (or double-click `Start-TrustIssues.cmd` on Windows) for [`http://127.0.0.1:8341`](http://127.0.0.1:8341).
- **Tests:** Run `.venv\Scripts\python.exe -m pytest -q` on Windows (`.venv/bin/python -m pytest -q` on macOS/Linux).
- **Shared quota:** Run `server/setup.sql` in Supabase PostgreSQL and set `DATABASE_URL` in `.env`.

</details>
