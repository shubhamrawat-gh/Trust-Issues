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

**Local use requires no database.** Add your own provider keys to `.env`. A VirusTotal key covers domains, URL hosts, public IP addresses and SHA-256 hashes. Leave unused keys and `DATABASE_URL` blank. Keep `ENABLE_LIVE=local` and `ENABLE_FEEDS=0`.

Single checks, extended checks, local IOC extraction, CSV export and PDF reports work in this configuration. Each lookup uses the configured providers for that indicator type. The local check counter resets on server restart. **Check database** stays disabled until you set up your own feeds. The download includes neither credentials nor feed data.

| Key | What it checks | Needed |
| --- | --- | --- |
| `VIRUSTOTAL_API_KEY` | Domains, IPs, and SHA-256 hashes | Recommended |
| `ABUSECH_AUTH_KEY` | ThreatFox domains and MalwareBazaar hashes | Optional |
| `GOOGLE_SAFE_BROWSING_API_KEY` | Safe Browsing homepage checks | Optional |
| `ABUSEIPDB_API_KEY` | IP abuse reports | Optional |
| `IPINFO_TOKEN` | Network and country context | Optional |
| `OTX_KEY` | AlienVault OTX mentions | Optional |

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
4. Review the timeline and source evidence. **Get report** downloads the detailed PDF in your browser.

**Bulk check** reads UTF-8 CSV, TXT and LOG files up to 1 MB. Use one value per line or an Indicator column. **Extract IOCs** finds hosts, public IPs and hashes in unstructured text. The browser removes duplicates, credentials and URL paths before review. Only selected indicators go to the server. CSV exports contain the selected values or filtered results. Results automatically display local dates, times and relative ages. The PDF includes UTC times and original epoch values.

Database checks compare up to 500 unique indicators against the latest imported feeds. Extended checks process up to 10 indicators in sequence using the regular provider quota. Cancel stops further requests. Evidence and scoring are deterministic. No model service or visitor history is used.

### Optional database feeds

Run `server/setup.sql` and then `server/feeds.sql` in the Supabase SQL editor. Set `DATABASE_URL` and `ENABLE_FEEDS=1` locally. Keep the app running for scheduled sync. To run the same due-feed check manually, use `.venv\Scripts\python.exe -m server.feeds`. The importer checks every 15 minutes, retries failures after an hour and uses an advisory lock to avoid overlapping imports.

| Source | Imported scope | Refresh |
|---|---|---|
| [ThreatFox](https://threatfox.abuse.ch/api/) | Recent seven-day domain and SHA-256 records | 6 hours |
| [MalwareBazaar](https://bazaar.abuse.ch/export/) | Recent hash CSV with signature and observation time | 6 hours |
| [URLhaus](https://urlhaus.abuse.ch/api/) | Exact entries in the host file, context only | 6 hours |
| [IPsum](https://github.com/stamparm/ipsum) | Level 3 public addresses, context only | Daily |
| [HaGeZi TIF Mini](https://github.com/hagezi/dns-blocklists) | Exact domain matches, context only | Daily |

The three abuse.ch feeds require `ABUSECH_AUTH_KEY`. Use these sources for the local classroom project under their respective terms. Keep the data private and check redistribution rights before sharing datasets. No samples are downloaded. A source becomes unavailable after two missed refresh windows. No match cannot establish safety.

Only the backend reads the private tables. Imports stage data with PostgreSQL COPY, update changed records, remove retired memberships and retain aggregate sync logs for 30 days. Loads are limited to 24 MB and 200,000 eligible records per feed. The importer skips a snapshot if its estimated footprint would take total database size above 350 MB or if more than 75% of the previous source disappears. Check `classroom.feed_sync_logs` for totals and failures. A hard storage quota still applies independently of these estimates.

<details>
<summary>Production mode, Windows launcher, tests, and shared quota</summary>

- **Production mode:** Run `npm start` (or double-click `Start-TrustIssues.cmd` on Windows) for [`http://127.0.0.1:8341`](http://127.0.0.1:8341).
- **Tests:** Run `.venv\Scripts\python.exe -m pytest -q` on Windows (`.venv/bin/python -m pytest -q` on macOS/Linux). Run the extractor and timestamp tests with `node --experimental-strip-types --test tests/indicators.mjs tests/timestamps.mjs` on Node 22.6+.
- **Shared quota:** Run `server/setup.sql` in Supabase PostgreSQL and set `DATABASE_URL` in `.env`.

</details>
