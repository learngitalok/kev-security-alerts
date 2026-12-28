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
```

### Alert Routing Rules

| Channel | Alerts Sent | Purpose |
| :--- | :--- | :--- |
| **Discord** | All CISA KEV entries (Low, Medium, High, Critical, Unknown) + reviewed Critical/High GHSA | Complete searchable log |
| **Telegram** | CISA KEV (excluding Low) + Critical GHSA | Real-time broadcast for unlimited subscribers |
| **WhatsApp** | **Critical & High** CISA KEV entries only | Low-noise, high-priority direct alerts |

---

## Repository Structure

| File | Description |
| :--- | :--- |
| `check_kev.py` | Core script handling feed polling, NVD/EPSS enrichment, deduplication, and multi-channel dispatch (`REQUEST_TIMEOUT = 30`). |
| `.github/workflows/cisa-kev.yml` | GitHub Actions workflow running every 2 hours (and on manual trigger), injecting secrets and committing updated state. |
| `seen_cves.json` | Sorted JSON array of previously alerted `CVE-...` and `GHSA-...` IDs to prevent duplicate notifications. |

---

## Setup & Configuration

### 1. Required GitHub Actions Secrets
Add these under **Settings → Secrets and variables → Actions**:

| Secret Name | Value | Format / Notes |
| :--- | :--- | :--- |
| `WEBHOOK_URL` | Discord channel webhook URL | `https://discord.com/api/webhooks/...` |
| `TELEGRAM_BOT_TOKEN` | Bot token from `@BotFather` | `123456789:ABCdef...` |
| `TELEGRAM_CHAT_ID` | Target Telegram channel/group ID | e.g., `-1001234567890` |
| `WA_TOKEN` | Meta **Permanent System User** token | Needs `whatsapp_business_messaging` & `whatsapp_business_management` |
| `WA_PHONE_ID` | Meta **Phone number ID** | ~15-digit ID from **WhatsApp → API Setup** (not the phone number itself) |
| `WA_TO_NUMBER` | Recipient WhatsApp number(s) | Digits only with country code; comma-separated for multiple (e.g., `447700900123,919876543210`) |

### 2. Meta / WhatsApp Configuration Notes
Store these separately in a password manager (never commit them to this repository):
* **Meta Business Portfolio ID** & admin email address
* **WhatsApp Business Account (WABA) ID**
* **6-digit Cloud API Two-Step Verification PIN** (used for the `/register` API call)
* **Approved Template:**
  * Name: `cve_alert`
  * Language code: `en` (or `en_US` — must match WhatsApp Manager exactly)
  * Body: `Security Alert: {{1}}. Please review the advisory.`
* **Graph API Version:** `v26.0` (configured via `WA_API_VERSION` in `check_kev.py`)

---

## Onboarding Other Users

* **Discord / Telegram (Recommended for groups):** Share the Discord server or Telegram channel invite link. No secret or code changes are needed.
* **WhatsApp (Direct 1:1 alerts):**
  * **On Meta's Test Number (~5 recipient limit):** Add their number under **Meta Developer Console → WhatsApp → API Setup → To → Manage phone number list**, enter the OTP sent to their WhatsApp, and append their number to `WA_TO_NUMBER` in GitHub Secrets (comma-separated, no `+` or spaces).
  * **On a Production Number:** Register a dedicated business number in WhatsApp Manager, collect recipient opt-in, update `WA_PHONE_ID` in GitHub Secrets, and run the `/register` endpoint once with your 6-digit PIN.

---

## Testing & Troubleshooting

### Manual Test Run
1. Delete one CVE entry from `seen_cves.json` and commit the change.
2. Go to **Actions → CISA KEV Monitor → Run workflow**.
3. Verify the alert arrives on the expected channel(s) and `seen_cves.json` is automatically updated.

### Common WhatsApp API Errors
* **`400 Account not registered` (`#133010`):** Run the `/register` POST request (`https://graph.facebook.com/v26.0/<WA_PHONE_ID>/register`) with `{"messaging_product": "whatsapp", "pin": "<6-digit-PIN>"}`.
  * *PowerShell example:*
    ```powershell
    $headers = @{ "Authorization" = "Bearer YOUR_WA_TOKEN"; "Content-Type" = "application/json" }
    $body = @{ "messaging_product" = "whatsapp"; "pin" = "123456" } | ConvertTo-Json
    Invoke-RestMethod -Uri "https://graph.facebook.com/v26.0/YOUR_PHONE_NUMBER_ID/register" -Method Post -Headers $headers -Body $body
    ```
* **`400 Recipient phone number not in allowed list` (`#131030`):** Add and verify the number in Meta's **API Setup → To** list.
* **`400 Template name does not exist` (`#132001`):** Confirm `cve_alert` shows **Active – Quality pending** in WhatsApp Manager and that `"en"` vs `"en_US"` matches in `check_kev.py`.
