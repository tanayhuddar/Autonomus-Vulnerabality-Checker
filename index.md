# NexScan (Autonomous Vulnerability Scanner)

This is the documentation site for the **Autonomous Vulnerability Scanner (NexScan)** project.

## What GitHub can host

- **GitHub Repo**: source code, issues, releases (already hosted here).
- **GitHub Pages**: **static** site (docs/landing page) ✅

GitHub Pages **cannot** run the live Flask + Celery + Redis services needed for scanning. For a live deployment, use a VM/container platform (example: Google Compute Engine).

## Project links

- Source repo: https://github.com/Sushanth-1000/autonomous-vulnerability-scanner
- Main docs: see the repo `README.md`
- Google Cloud (GCE) guide: `deploy/gcp/GCE_LAUNCH_STEP_BY_STEP.md`

## Quick local run (Docker)

1. Create a `.env` file:

```bash
REDIS_PASSWORD=change-me
ALLOW_PRIVATE_TARGETS=false
# NEXSCAN_API_KEY=
```

2. Start:

```bash
docker compose up --build
```

3. Open:

- http://127.0.0.1:5000

## Legal / ethics

Use only on targets you own or have explicit permission to test.
