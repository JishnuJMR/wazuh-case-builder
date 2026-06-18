# Wazuh Case Builder

A command-line tool that converts Wazuh alert JSON files into structured 
investigation reports with MITRE ATT&CK-based checklists.

## What it does
- Parses Wazuh alert JSON
- Maps alerts to MITRE ATT&CK techniques
- Generates technique-specific investigation checklists
- Optionally enriches with live agent data from Wazuh API
- Saves a complete Markdown investigation report

## Installation
pip install requests

## Setup
1. Copy config.json.example to config.json
2. Fill in your Wazuh server details

## Usage
python investigate.py
python investigate.py --file alerts/alert.json
python investigate.py --id 5763
python investigate.py --file alerts/alert.json --no-api

## Flags
--file     Path to a specific alert JSON file
--id       Search alerts/ folder by rule ID
--no-api   Skip Wazuh API enrichment, use local data only

## Supported MITRE Techniques
- T1110  - Brute Force
- T1059.001 - PowerShell
- T1078  - Valid Accounts
- T1003  - Credential Dumping
- T1055  - Process Injection

## Requirements
- Python 3.8+
- requests library
- Wazuh 4.7+ (optional, for live enrichment)