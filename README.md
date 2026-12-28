# Automated Multi-Channel Vulnerability Monitor

An automated GitHub Actions pipeline that monitors **CISA's Known Exploited Vulnerabilities (KEV)** catalog and **GitHub Security Advisories (GHSA)**, enriches each finding with **CVSS severity** (NVD) and **30-day exploitation probability** (FIRST EPSS), and routes alerts to **Discord**, **Telegram**, and **WhatsApp** based on source and severity.

---

## Architecture & Workflow

```text
GitHub Actions (cron: "0 */2 * * *" or manual workflow_dispatch)
        │
        ▼
  check_kev.py
   ├── Fetches CISA KEV feed ──────────────┐
   └── Fetches GitHub Advisories (GHSA) ───┤
                                           ▼
                                  Checks seen_cves.json
                                (skips already-alerted IDs)
                                           │
                                           ▼
                                  Enriches New Entries
                              ├── NVD API v2.0 (CVSS score & severity)
                              └── FIRST EPSS API (30-day exploit probability)
                                           │
                                           ▼
                               Routes Alerts by Severity
                    ┌──────────────────────┼──────────────────────┐
                    ▼                      ▼                      ▼
                 Discord                Telegram               WhatsApp
             (All KEV & GHSA)   (KEV excl. LOW + Crit GHSA)  (KEV Crit/High only)
                                           │
                                           ▼
                          Commits updated seen_cves.json to GitHub
