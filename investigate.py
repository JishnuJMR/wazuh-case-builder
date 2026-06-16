import json
import sys
import requests
import urllib3
import argparse

urllib3.disable_warnings()

# ── CONFIG ───────────────────────────────────────────────────────────
import os

config_path = "config.json"
if os.path.exists(config_path):
    with open(config_path) as f:
        config = json.load(f)
    BASE_URL = config.get("wazuh_url", "https://localhost:55000")
    USERNAME = config.get("username", "wazuh")
    PASSWORD = config.get("password", "wazuh")
else:
    print("Warning: config.json not found, using defaults")
    BASE_URL = "https://localhost:55000"
    USERNAME = "wazuh"
    PASSWORD = "wazuh"
# ── WAZUH API ────────────────────────────────────────────────────────
def get_token():
    response = requests.post(
        f"{BASE_URL}/security/user/authenticate",
        auth=(USERNAME, PASSWORD),
        verify=False
    )
    if response.status_code == 200:
        return response.json()["data"]["token"]
    else:
        print("Warning: Could not connect to Wazuh API, skipping agent enrichment")
        return None

def get_agent_info(token, agent_id="000"):
    headers = {"Authorization": f"Bearer {token}"}
    response = requests.get(
        f"{BASE_URL}/agents",
        headers=headers,
        params={"agents_list": agent_id},
        verify=False
    )
    if response.status_code == 200:
        items = response.json().get("data", {}).get("affected_items", [])
        if items:
            return items[0]
    return None

# ── CHECKLISTS ───────────────────────────────────────────────────────
CHECKLISTS = {
    "T1110": """- [ ] Did any login attempt SUCCEED? (most urgent question)
- [ ] Which account was targeted?
- [ ] Is the source IP known or expected?
- [ ] How many attempts were made and over what time period?
- [ ] If a login succeeded, what did the account do immediately after?
- [ ] Consider blocking the source IP if unauthorized""",

    "T1059.001": """- [ ] What was the full PowerShell command that ran?
- [ ] Was the -EncodedCommand flag used? (major red flag)
- [ ] What process launched PowerShell? (Word or Excel launching it = malware)
- [ ] Did PowerShell make any network connections?
- [ ] Did it download or write any files to disk?
- [ ] Check if this is a known admin script or unexpected execution""",

    "T1078": """- [ ] Is this account supposed to be active?
- [ ] Is the login time unusual for this user?
- [ ] Is the source IP or location unexpected?
- [ ] What did the account do after logging in?
- [ ] Check if the account was recently created by an attacker
- [ ] Reset credentials if compromise is suspected""",

    "T1003": """- [ ] Was LSASS accessed by an unexpected process?
- [ ] Was any tool like mimikatz or procdump executed?
- [ ] Did lateral movement occur immediately after this alert?
- [ ] Which accounts credentials may have been exposed?
- [ ] Isolate the machine before eradicating""",

    "T1055": """- [ ] Which legitimate process was injected into?
- [ ] What network connections did that process make?
- [ ] Did it spawn any child processes?
- [ ] Did it write any files?
- [ ] Isolate the machine FIRST, then kill the process
- [ ] Do not kill the process before understanding what it did""",

"T1053": """- [ ] Which scheduled task was created or modified?
- [ ] What command or script does the task run?
- [ ] Who created the task - is it a legitimate admin account?
- [ ] When is the task scheduled to run?
- [ ] Does the task survive a reboot? (persistence indicator)
- [ ] Check if the task was created around the time of other suspicious activity""",

"T1021": """- [ ] Which account was used for remote access?
- [ ] Is RDP or SSH access expected from this source IP?
- [ ] What time did the remote session occur?
- [ ] What actions were performed during the session?
- [ ] Check if this is lateral movement from another compromised host
- [ ] Review if any files were transferred during the session""",

"T1562": """- [ ] Which security tool was disabled or modified?
- [ ] What process made the change - is it legitimate?
- [ ] Did this happen immediately before or after another alert?
- [ ] Is this a known admin activity or unexpected?
- [ ] Re-enable the security tool after investigation
- [ ] Check what happened in the window when defenses were down""",

"T1105": """- [ ] What file was downloaded and from where?
- [ ] Is the source domain or IP known malicious?
- [ ] What process initiated the download?
- [ ] Was the file executed after downloading?
- [ ] Get the file hash and check it on VirusTotal
- [ ] Check if the file still exists on disk""",

"T1071": """- [ ] What process is making the network connection?
- [ ] Is the destination IP or domain known malicious?
- [ ] Is this traffic on an unusual port for HTTP/HTTPS?
- [ ] How frequently is the connection happening? (beaconing pattern)
- [ ] How much data is being transferred?
- [ ] Block the destination and monitor for reconnection attempts""",
}

def get_checklist(technique_id):
    return CHECKLISTS.get(
        technique_id,
        "- [ ] Review alert details manually\n- [ ] Escalate if behaviour seems suspicious\n- [ ] Document your findings"
    )

# ── REPORT GENERATOR ─────────────────────────────────────────────────
def generate_report(alert_data, agent_data=None):

    # Build agent section from live API if available, else fall back to alert data
    if agent_data:
        agent_section = f"""- **Agent Name:** {agent_data.get('name', 'N/A')}
- **Agent ID:** {agent_data.get('id', 'N/A')}
- **Status:** {agent_data.get('status', 'N/A')}
- **OS:** {agent_data.get('os', {}).get('name', 'N/A')} {agent_data.get('os', {}).get('version', '')}
- **Agent IP:** {agent_data.get('ip', 'N/A')}
- **Wazuh Version:** {agent_data.get('version', 'N/A')}
- **Last Seen:** {agent_data.get('lastKeepAlive', 'N/A')}"""
    else:
        agent_section = f"""- **Agent Name:** {alert_data['agent_name']}
- **Agent IP:** {alert_data['agent_ip']}
- **Note:** Could not reach Wazuh API for live agent data"""

    report = f"""# Wazuh Investigation Report

## Alert Summary
- **Rule:** {alert_data['rule_description']}
- **Rule ID:** {alert_data['rule_id']}
- **Severity:** {alert_data['rule_level']}/15
- **Timestamp:** {alert_data['timestamp']}

## MITRE ATT&CK
- **Technique ID:** {alert_data['mitre_id']}
- **Tactic:** {alert_data['mitre_tactic']}
- **Technique:** {alert_data['mitre_technique']}

## Affected Host (Live from Wazuh API)
{agent_section}

## Attack Details
- **Source IP:** {alert_data['src_ip']}
- **Targeted Account:** {alert_data['dst_user']}

## Investigation Checklist
{get_checklist(alert_data['mitre_id'])}

## Raw Evidence
{alert_data['full_log']}

## Analyst Notes
_Add your investigation findings here_

---
*Generated by Wazuh Case Builder*
"""
    return report

# ── MAIN ─────────────────────────────────────────────────────────────
# Step 1: Read alert file
parser = argparse.ArgumentParser(
    description="Wazuh Case Builder - Generate investigation reports from Wazuh alerts"
)
parser.add_argument(
    "--file",
    default=None,
    help="Path to Wazuh alert JSON file"
)
parser.add_argument(
    "--id",
    default=None,
    help="Alert rule ID to search for in alerts folder"
)
parser.add_argument(
    "--no-api",
    action="store_true",
    help="Skip Wazuh API, use local data only"
)
args = parser.parse_args()

# ── RESOLVE WHICH FILE TO USE ────────────────────────────────────────
if args.id:
    # Search alerts folder for matching alert
    alerts_folder = "alerts"
    matched_file = None

    if not os.path.exists(alerts_folder):
        print(f"Error: alerts/ folder not found")
        sys.exit(1)

    for fname in os.listdir(alerts_folder):
        if fname.endswith(".json"):
            fpath = os.path.join(alerts_folder, fname)
            with open(fpath) as f:
                try:
                    data = json.load(f)
                    rule_id = data.get("rule", {}).get("id", "")
                    if rule_id == args.id:
                        matched_file = fpath
                        break
                except json.JSONDecodeError:
                    continue

    if not matched_file:
        print(f"Error: No alert found with rule ID '{args.id}' in alerts/ folder")
        sys.exit(1)

    filename = matched_file
    print(f"Found alert: {matched_file}")

elif args.file:
    filename = args.file

else:
    # Default fallback
    filename = "alert.json"


with open(filename, "r") as f:
    alert = json.load(f)

# Step 2: Extract alert fields
rule_description = alert.get("rule", {}).get("description", "N/A")
rule_level       = alert.get("rule", {}).get("level", "N/A")
rule_id          = alert.get("rule", {}).get("id", "N/A")

mitre_id        = alert.get("rule", {}).get("mitre", {}).get("id", ["N/A"])[0]
mitre_tactic    = alert.get("rule", {}).get("mitre", {}).get("tactic", ["N/A"])[0]
mitre_technique = alert.get("rule", {}).get("mitre", {}).get("technique", ["N/A"])[0]

agent_name = alert.get("agent", {}).get("name", "N/A")
agent_ip   = alert.get("agent", {}).get("ip", "N/A")
agent_id   = alert.get("agent", {}).get("id", "000")

timestamp = alert.get("timestamp", "N/A")
src_ip    = alert.get("data", {}).get("srcip", "N/A")
dst_user  = alert.get("data", {}).get("dstuser", "N/A")
full_log  = alert.get("full_log", "N/A")

alert_data = {
    "rule_description": rule_description,
    "rule_id":          rule_id,
    "rule_level":       rule_level,
    "timestamp":        timestamp,
    "mitre_id":         mitre_id,
    "mitre_tactic":     mitre_tactic,
    "mitre_technique":  mitre_technique,
    "agent_name":       agent_name,
    "agent_ip":         agent_ip,
    "src_ip":           src_ip,
    "dst_user":         dst_user,
    "full_log":         full_log,
}

# Step 3: Print terminal summary
print("=== ALERT SUMMARY ===")
print(f"Time      : {timestamp}")
print(f"Rule      : {rule_description}")
print(f"Rule ID   : {rule_id}")
print(f"Severity  : {rule_level}/15")
print()
print("=== MITRE ATT&CK ===")
print(f"Technique ID : {mitre_id}")
print(f"Tactic       : {mitre_tactic}")
print(f"Technique    : {mitre_technique}")
print()

# Step 4: Enrich with live Wazuh API
token = None
agent_data = None

if not args.no_api:
    print("=== CONNECTING TO WAZUH API ===")
    token = get_token()
    if token:
        agent_data = get_agent_info(token, agent_id)
        if agent_data:
            print(f"Agent Name   : {agent_data.get('name', 'N/A')}")
            print(f"Status       : {agent_data.get('status', 'N/A')}")
            print(f"OS           : {agent_data.get('os', {}).get('name', 'N/A')}")
        else:
            print("Could not retrieve agent data")
else:
    print("=== SKIPPING API (--no-api flag) ===")

# Step 5: Generate and save report
print()
report = generate_report(alert_data, agent_data)
output_filename = f"report_{rule_id}.md"

with open(output_filename, "w") as f:
    f.write(report)

print(f"=== REPORT SAVED ===")
print(f"File: {output_filename}")

