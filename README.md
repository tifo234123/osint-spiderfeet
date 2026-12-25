# OSINT-SpiderFeet

A self-hosted OSINT platform that shows a security team what has leaked about the organization it protects. It checks known breaches, watches dark-web sources over Tor, and uses AI to turn raw pages into findings you can verify.

![A breach search showing the risk score and an infostealer alert](docs/screenshots/breach-search.webp)

> **Defensive use only.** Monitor only organizations you are authorized to protect. The platform does not buy stolen data, log in with leaked credentials or automate account takeover.

## What it does

- **Breach search.** Look up an email or domain across Have I Been Pwned, XposedOrNot, LeakCheck, Hudson Rock and your own local corpus. You get one risk score and the reasons behind it.
- **Private password check.** Only a short hash prefix leaves the browser (k-anonymity), never the password.
- **Dark-web crawling.** Approved `.onion` sources are crawled over Tor, each on its own isolated circuits. If Tor fails, they never fall back to the open web.
- **AI source discovery.** An AI scout proposes and scores new sources. A person approves them before anything is crawled.
- **Findings with proof.** Every AI finding points to the exact text it came from, with a SHA-256 hash of the excerpt.
- **Cost control.** Models from several providers with automatic fallback, a monthly spending cap and a log of every AI run.

## Screenshots

The interface is real. The data is made up, using reserved `example` domains.

### Findings extracted by AI

![A list of findings with severity, risk score and confidence](docs/screenshots/findings.webp)

### Evidence viewer

The highlighted text is what the finding is based on.

![A captured page with the evidence highlighted](docs/screenshots/evidence.webp)

### Sources and crawl control

![The table of approved sources with their network and isolation](docs/screenshots/sources.webp)

### System overview

![The health of each service and the AI provider setup](docs/screenshots/overview.webp)

## How it is built

| Part | Technology |
| --- | --- |
| Web app | Next.js, React, TypeScript, Tailwind CSS |
| API | Python, FastAPI |
| Background jobs | Celery, Redis |
| Data | PostgreSQL for records, MinIO for captured evidence |
| Dark-web access | Tor in its own container |

## Run it

You need Docker with Compose v2.

```bash
git clone https://github.com/tifo234123/osint-spiderfeet
cd osint-spiderfeet
cp .env.example .env     # then replace every change-me-in-production value
make up                  # Windows: ./make.ps1 up
make migrate
make seed                # optional: loads synthetic sample data
```

Open http://localhost:3000. AI features need at least one provider key in `.env`. The [runbook](docs/runbook.md) covers setup, checks and troubleshooting.

**There is no login yet**, so keep it on localhost. Do not expose it to a network.

## Status

| Working | Planned |
| --- | --- |
| Overview, breach search, dark-web feed, sources and crawling, AI scout | Domain monitoring, watchlists, alert rules, reports, user accounts |

The project was first called SentinelForge, and the code still uses `sentinelforge` in package, database and container names.
