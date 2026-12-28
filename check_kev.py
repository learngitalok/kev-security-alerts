import json
import os
import time
import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_API_URL = "https://api.first.org/data/v1/epss"
GHSA_API_URL = "https://api.github.com/advisories"
STATE_FILE = "seen_cves.json"

WEBHOOK_URL = os.environ.get("WEBHOOK_URL")
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")

WA_TOKEN = os.environ.get("WA_TOKEN")
WA_PHONE_ID = os.environ.get("WA_PHONE_ID")
WA_TO_NUMBER = os.environ.get("WA_TO_NUMBER")
## WA_TEMPLATE_NAME = "cve_alert"
WA_TEMPLATE_NAME = "hello_world"
WA_API_VERSION = "v26.0"

REQUEST_TIMEOUT = 30


def load_seen():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r") as f:
            return set(json.load(f))
    return set()


def save_seen(seen):
    with open(STATE_FILE, "w") as f:
        json.dump(sorted(list(seen)), f, indent=2)


def get_cvss_info(cve_id):
    """Fetch CVSS score and severity label from NVD API v2.0."""
    if not cve_id or not cve_id.startswith("CVE-"):
        return None, "UNKNOWN"
    try:
        resp = requests.get(
            NVD_API_URL, params={"cveId": cve_id}, timeout=REQUEST_TIMEOUT
        )
        resp.raise_for_status()
        vulns = resp.json().get("vulnerabilities", [])
        if not vulns:
            return None, "UNKNOWN"

        metrics = vulns[0].get("cve", {}).get("metrics", {})
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                cvss_data = metrics[key][0].get("cvssData", {})
                score = cvss_data.get("baseScore")
                severity = cvss_data.get("baseSeverity")
                if not severity and score is not None:
                    if score >= 9.0:
                        severity = "CRITICAL"
                    elif score >= 7.0:
                        severity = "HIGH"
                    elif score >= 4.0:
                        severity = "MEDIUM"
                    else:
                        severity = "LOW"
                return score, (severity or "UNKNOWN").upper()
    except Exception as e:
        print(f"NVD lookup failed for {cve_id}: {e}")
    return None, "UNKNOWN"


def get_epss_score(cve_id):
    """Fetch 30-day exploitation probability from FIRST EPSS."""
    if not cve_id or not cve_id.startswith("CVE-"):
        return "N/A"
    try:
        resp = requests.get(
            EPSS_API_URL, params={"cve": cve_id}, timeout=REQUEST_TIMEOUT
        )
        resp.raise_for_status()
        data = resp.json().get("data", [])
        if data:
            epss = float(data[0].get("epss", 0)) * 100
            percentile = float(data[0].get("percentile", 0)) * 100
            return f"{epss:.1f}% (top {max(0.1, 100 - percentile):.1f}%)"
    except Exception as e:
        print(f"EPSS lookup failed for {cve_id}: {e}")
    return "N/A"


def get_severity_badge(severity):
    badges = {
        "CRITICAL": "🔴 CRITICAL",
        "HIGH": "🟠 HIGH",
        "MEDIUM": "🟡 MEDIUM",
        "LOW": "🟢 LOW",
    }
    return badges.get(severity, "⚪ UNKNOWN")


def dispatch_notification(title, body, wa_text, severity, source):
    """Route notifications to Discord, Telegram, and WhatsApp based on source & severity."""
    # 1. Discord — send everything
    if WEBHOOK_URL:
        try:
            if "discord.com" in WEBHOOK_URL:
                payload = {"content": f"**{title}**\n{body.replace('*', '**')}"}
            else:
                payload = {"text": f"*{title}*\n{body}"}
            resp = requests.post(WEBHOOK_URL, json=payload, timeout=REQUEST_TIMEOUT)
            resp.raise_for_status()
        except requests.RequestException as e:
            print(f"Discord notification failed: {e}")

    # 2. Telegram — CISA KEV (except LOW) + CRITICAL GHSA
    send_tg = (source == "CISA_KEV" and severity != "LOW") or (
        source == "GHSA" and severity == "CRITICAL"
    )
    if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID and send_tg:
        try:
            tg_url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
            tg_payload = {
                "chat_id": TELEGRAM_CHAT_ID,
                "text": f"*{title}*\n{body}",
                "parse_mode": "Markdown",
            }
            tg_resp = requests.post(tg_url, json=tg_payload, timeout=REQUEST_TIMEOUT)
            tg_resp.raise_for_status()
        except requests.RequestException as e:
            print(f"Telegram notification failed: {e}")

    # 3. WhatsApp — ONLY CRITICAL and HIGH from CISA KEV
    send_wa = source == "CISA_KEV" and severity in ("CRITICAL", "HIGH")
    if WA_TOKEN and WA_PHONE_ID and WA_TO_NUMBER and send_wa:
        wa_url = f"https://graph.facebook.com/{WA_API_VERSION}/{WA_PHONE_ID}/messages"
        wa_headers = {
            "Authorization": f"Bearer {WA_TOKEN}",
            "Content-Type": "application/json",
        }
        recipients = [num.strip() for num in WA_TO_NUMBER.split(",") if num.strip()]
        for recipient in recipients:
          #  wa_payload = {
          #      "messaging_product": "whatsapp",
          #      "to": recipient,
          #      "type": "template",
          #      "template": {
          #          "name": WA_TEMPLATE_NAME,
          #          "language": {"code": "en"},
          #          "components": [
          #              {
          #                  "type": "body",
          #                  "parameters": [{"type": "text", "text": wa_text}],
          #              }
          #          ],
          #      },
          #  }

          wa_payload = {
               "messaging_product": "whatsapp",
               "to": recipient,
               "type": "template",
               "template": {
                   "name": WA_TEMPLATE_NAME,
                   "language": {"code": "en_US"},
                       },
             }  
            try:
                wa_resp = requests.post(
                    wa_url,
                    headers=wa_headers,
                    json=wa_payload,
                    timeout=REQUEST_TIMEOUT,
                )
                if not wa_resp.ok:
                    print(
                        f"WhatsApp API Error for {recipient} ({wa_resp.status_code}): {wa_resp.text}"
                    )
            except requests.RequestException as e:
                print(f"WhatsApp notification failed for {recipient}: {e}")


def fetch_ghsa(per_page=15):
    """Fetch recent reviewed Critical/High advisories from GitHub Advisory Database."""
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2026-03-10",
    }
    params = {
        "type": "reviewed",
        "severity": "critical,high",
        "per_page": per_page,
    }
    resp = requests.get(
        GHSA_API_URL, headers=headers, params=params, timeout=REQUEST_TIMEOUT
    )
    resp.raise_for_status()
    return resp.json()


def process_cisa_kev(seen, is_initial_run):
    try:
        resp = requests.get(KEV_URL, timeout=REQUEST_TIMEOUT)
        resp.raise_for_status()
        vulnerabilities = resp.json().get("vulnerabilities", [])
    except requests.RequestException as e:
        print(f"CISA KEV fetch failed (skipping this run): {e}")
        return 0

    if is_initial_run:
        seen.update(v["cveID"] for v in vulnerabilities)
        return 0

    new_count = 0
    for vuln in vulnerabilities:
        cve_id = vuln["cveID"]
        if cve_id in seen:
            continue

        score, severity = get_cvss_info(cve_id)
        epss_text = get_epss_score(cve_id)
        badge = get_severity_badge(severity)
        score_text = f"{score}" if score is not None else "N/A"

        title = f"🚨 [CISA KEV | {badge} | CVSS {score_text}] {cve_id} ({vuln['vendorProject']} - {vuln['product']})"
        body = (
            f"*Severity:* {badge} (CVSS: {score_text}) | *EPSS:* {epss_text}\n"
            f"*Vulnerability:* {vuln['vulnerabilityName']}\n"
            f"*Date Added:* {vuln['dateAdded']} | *Due Date:* {vuln['dueDate']}\n"
            f"*Action:* {vuln['requiredAction']}\n"
            f"*Details:* {vuln['shortDescription']}\n"
            f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        )
        wa_text = (
            f"[{severity} | CVSS {score_text} | EPSS {epss_text}] {cve_id} "
            f"({vuln['vendorProject']} - {vuln['product']}) | "
            f"{vuln['vulnerabilityName']} | Due: {vuln['dueDate']} | "
            f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        )

        dispatch_notification(title, body, wa_text, severity, source="CISA_KEV")
        seen.add(cve_id)
        new_count += 1
        time.sleep(1.5)  # Stay within NVD public API rate limits

    return new_count


def process_ghsa(seen, is_initial_run):
    try:
        advisories = fetch_ghsa(per_page=15)
    except requests.RequestException as e:
        print(f"GHSA fetch failed (skipping this run): {e}")
        return 0

    has_ghsa_state = any(entry.startswith("GHSA-") for entry in seen)
    if is_initial_run or not has_ghsa_state:
        for adv in advisories:
            if adv.get("ghsa_id"):
                seen.add(adv["ghsa_id"])
            if adv.get("cve_id"):
                seen.add(adv["cve_id"])
        print(f"Seeded {len(advisories)} existing GHSA entries without alerting.")
        return 0

    new_count = 0
    for adv in advisories:
        ghsa_id = adv.get("ghsa_id")
        cve_id = adv.get("cve_id")
        if not ghsa_id or ghsa_id in seen or (cve_id and cve_id in seen):
            continue

        severity = (adv.get("severity") or "UNKNOWN").upper()
        cvss_obj = adv.get("cvss") or {}
        score = cvss_obj.get("score")
        score_text = f"{score}" if score is not None else "N/A"
        epss_text = get_epss_score(cve_id) if cve_id else "N/A"
        badge = get_severity_badge(severity)
        label_id = f"{ghsa_id} / {cve_id}" if cve_id else ghsa_id
        summary = adv.get("summary", "No summary provided.")
        url = adv.get("html_url", f"https://github.com/advisories/{ghsa_id}")

        title = f"📦 [GHSA | {badge} | CVSS {score_text}] {label_id}"
        body = (
            f"*Severity:* {badge} (CVSS: {score_text}) | *EPSS:* {epss_text}\n"
            f"*Summary:* {summary}\n"
            f"{url}"
        )
        wa_text = f"[GHSA {severity}] {label_id} | {summary} | {url}"

        dispatch_notification(title, body, wa_text, severity, source="GHSA")
        seen.add(ghsa_id)
        if cve_id:
            seen.add(cve_id)
        new_count += 1
        time.sleep(0.5)

    return new_count


def main():
    seen = load_seen()
    is_initial_run = len(seen) == 0

    kev_count = process_cisa_kev(seen, is_initial_run)
    ghsa_count = process_ghsa(seen, is_initial_run)

    save_seen(seen)
    print(f"Done. New CISA KEV alerts: {kev_count} | New GHSA alerts: {ghsa_count}")


if __name__ == "__main__":
    main()
