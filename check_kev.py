import json
import os
import requests
 
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
STATE_FILE = "seen_cves.json"
WEBHOOK_URL = os.environ["WEBHOOK_URL"]
 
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
 
    if "discord.com" in WEBHOOK_URL:
        payload = {"content": f"**{title}**\n{body.replace('*', '**')}"}
    else:
        payload = {"text": f"*{title}*\n{body}"}
 
    resp = requests.post(WEBHOOK_URL, json=payload, timeout=10)
    resp.raise_for_status()
 
def main():
    seen = load_seen()
    data = requests.get(KEV_URL, timeout=15).json()
    vulnerabilities = data.get("vulnerabilities", [])
 
    # On first run, seed the state file with existing CVEs without spamming the channel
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
 
