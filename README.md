# TrustIssues

Check a public domain, URL, IP address or SHA-256 file hash against live threat intelligence reports. TrustIssues shows the sources behind each finding, explains missing coverage and lets you print a report or save it as a PDF.

## Run on Windows

1. Install [Node.js 24 LTS](https://nodejs.org/) with npm and [Python 3.11 or later](https://www.python.org/downloads/windows/) with pip and venv. Python 3.14 is recommended. Enable the Python launcher or add Python to PATH.
2. Extract the entire ZIP into a writable folder. Open the folder containing `Start-TrustIssues.cmd`.
3. Copy `.env.example` to `.env` and open `.env` in a text editor. Add your own API keys after the equals signs. Start with `VIRUSTOTAL_API_KEY` to cover all three lookup types. Leave unused keys and `DATABASE_URL` blank.
4. Double-click **Start-TrustIssues.cmd**. The first launch needs internet access to install dependencies and build the interface. The launcher starts both the interface and Python API and opens [TrustIssues on your computer](http://127.0.0.1:8341/).
5. Keep the window open while using the app. Press **Ctrl+C** to stop. Restart after changing keys.

If you run the launcher before creating `.env`, it copies the example automatically. Edit the generated `.env` and restart. Check that Windows did not append `.txt`. Never share a configured folder or commit your keys.

## Choose your providers

| Variable | What it adds |
| --- | --- |
| `VIRUSTOTAL_API_KEY` | [VirusTotal](https://www.virustotal.com/gui/my-apikey) engine verdicts for hosts, IP addresses and hashes |
| `ABUSECH_AUTH_KEY` | [ThreatFox and MalwareBazaar](https://auth.abuse.ch/) domain and file hash reports |
| `GOOGLE_SAFE_BROWSING_API_KEY` | [Safe Browsing](https://developers.google.com/safe-browsing) checks for the HTTPS homepage |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://www.abuseipdb.com/account/api) IP abuse reports |
| `IPINFO_TOKEN` | [IPinfo Lite](https://ipinfo.io/lite) network and country context |
| `OTX_KEY` | [AlienVault OTX](https://otx.alienvault.com/) community mentions |
| `GEMINI_API_KEY` | Optional [Gemini](https://aistudio.google.com/apikey) explanations when evidence is available |

Use keys you are authorized to use and check your provider terms, quotas and billing settings. Blank keys disable the corresponding integrations. With no applicable key, the app cannot perform that lookup.

## What leaves your computer

Pressing **Check** sends the host, public IP or hash to the configured services for that input. They may log it. URL paths, queries and fragments stay in your browser. For domains, Google's favicon service receives the host to retrieve its icon. Files are never uploaded. Avoid private or sensitive inputs.

Python calculates the score. Optional Gemini summaries use structured evidence without the submitted target. A rule-based explanation remains available if AI fails. Missing or stale evidence can leave a result unscored. A low score does not guarantee safety.

The app does not save investigation history. By default, a local process keeps a counter in memory with 16 seconds between accepted checks and a limit of 40 per UTC day. Restarting clears the local counter. The optional `DAILY_CHECK_LIMIT` accepts 1 to 200. A check can contact multiple providers and consumes one slot even if they fail.

## Troubleshooting

- **Port 8341 is in use** — Close the previous TrustIssues window or open the already running app.
- **No providers available** — Check that the key matches the input type and that you edited `.env` next to `package.json`.
- **Provider limited or unavailable** — Check that provider's dashboard. The report identifies partial results.
- **Setup fails** — Open a terminal in the extracted folder and run `npm start` to see the error. Reopen the terminal after installing Node.js or Python.

## Development

Run `npm run setup` to install dependencies. Use `npm run dev` for a local development interface on port 8343 and API on port 8342. Run `npm start` for the combined app. On Windows, run `.venv\Scripts\python.exe -m pytest -q` for the unit tests.

Optional shared counters use [server/setup.sql](server/setup.sql) with Supabase PostgreSQL. Run it again when upgrading an existing counter, then use a TLS connection with read and update access to the quota row. A failed quota check blocks lookups. The shared counter spaces requests by three seconds and can return partial results while VirusTotal is cooling down.

The globe uses a land mask derived from Natural Earth via world-atlas. Inter is served locally.
