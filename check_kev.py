import json
import os
import requests

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
STATE_FILE = "seen_cves.json"

WEBHOOK_URL = os.environ.get("WEBHOOK_URL")
TELEGRAM_BOT_TOKEN = os.environ.get("TELEGRAM_BOT_TOKEN")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID")

WA_TOKEN = os.environ.get("WA_TOKEN")
WA_PHONE_ID = os.environ.get("WA_PHONE_ID")
WA_TO_NUMBER = os.environ.get("WA_TO_NUMBER")
WA_TEMPLATE_NAME = "cve_alert"
WA_API_VERSION = "v26.0"


def load_seen():
    if os.path.exists(STATE_FILE):
        with open(STATE_FILE, "r") as f:
            return set(json.load(f))
    return set()


def save_seen(seen):
    with open(STATE_FILE, "w") as f:
        json.dump(sorted(list(seen)), f, indent=2)


def send_alert(vuln):
    cve_id = vuln["cveID"]
    title = f"🚨 CISA KEV Alert: {cve_id} ({vuln['vendorProject']} - {vuln['product']})"
    body = (
        f"*Vulnerability:* {vuln['vulnerabilityName']}\n"
        f"*Date Added:* {vuln['dateAdded']} | *Due Date:* {vuln['dueDate']}\n"
        f"*Action:* {vuln['requiredAction']}\n"
        f"*Details:* {vuln['shortDescription']}\n"
        f"https://nvd.nist.gov/vuln/detail/{cve_id}"
    )

    # 1. Send to Discord / Webhook
    if WEBHOOK_URL:
        if "discord.com" in WEBHOOK_URL:
            payload = {"content": f"**{title}**\n{body.replace('*', '**')}"}
        else:
            payload = {"text": f"*{title}*\n{body}"}
        resp = requests.post(WEBHOOK_URL, json=payload, timeout=10)
        resp.raise_for_status()

    # 2. Send to Telegram
    if TELEGRAM_BOT_TOKEN and TELEGRAM_CHAT_ID:
        tg_url = f"https://api.telegram.org/bot{TELEGRAM_BOT_TOKEN}/sendMessage"
        tg_payload = {
            "chat_id": TELEGRAM_CHAT_ID,
            "text": f"*{title}*\n{body}",
            "parse_mode": "Markdown",
        }
        tg_resp = requests.post(tg_url, json=tg_payload, timeout=10)
        tg_resp.raise_for_status()

    # 3. Send to WhatsApp (Meta Cloud API)
    if WA_TOKEN and WA_PHONE_ID and WA_TO_NUMBER:
        wa_url = f"https://graph.facebook.com/{WA_API_VERSION}/{WA_PHONE_ID}/messages"
        # WhatsApp template parameters do not allow raw newlines inside a single variable
        wa_text = (
            f"{cve_id} ({vuln['vendorProject']} - {vuln['product']}) | "
            f"{vuln['vulnerabilityName']} | "
            f"Due: {vuln['dueDate']} | "
            f"https://nvd.nist.gov/vuln/detail/{cve_id}"
        )
        wa_payload = {
            "messaging_product": "whatsapp",
            "to": WA_TO_NUMBER,
            "type": "template",
            "template": {
                "name": WA_TEMPLATE_NAME,
                "language": {"code": "en"},
                "components": [
                    {
                        "type": "body",
                        "parameters": [
                            {"type": "text", "text": wa_text}
                        ],
                    }
                ],
            },
        }
        wa_headers = {
            "Authorization": f"Bearer {WA_TOKEN}",
            "Content-Type": "application/json",
        }
        wa_resp = requests.post(wa_url, headers=wa_headers, json=wa_payload, timeout=10)
        wa_resp.raise_for_status()


def main():
    seen = load_seen()
    data = requests.get(KEV_URL, timeout=15).json()
    vulnerabilities = data.get("vulnerabilities", [])

    # On first run, seed the state file with existing CVEs without spamming the channels
    if not seen:
        save_seen({v["cveID"] for v in vulnerabilities})
        print(f"Initialized state with {len(vulnerabilities)} existing KEV entries.")
        return

    new_vulns = [v for v in vulnerabilities if v["cveID"] not in seen]
    for vuln in new_vulns:
        send_alert(vuln)
        seen.add(vuln["cveID"])

    if new_vulns:
        save_seen(seen)
        print(f"Sent {len(new_vulns)} new alerts.")


if __name__ == "__main__":
    main()
