# SAP Security Monitor — Azure Sentinel Integration
> **A Python-based log connector that bridges SAP audit events into Azure Sentinel (Microsoft Defender SIEM) for real-time threat detection, alerting, and incident response.**

![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python) ![Azure](https://img.shields.io/badge/Azure-Sentinel-0078D4?logo=microsoftazure) ![SAP](https://img.shields.io/badge/SAP-ERP%20Integration-0FAAFF?logo=sap) ![Status](https://img.shields.io/badge/Status-In%20Development-orange)

---

## Overview

Large enterprises run their core business processes on SAP. Yet SAP security events are rarely integrated into modern SIEM platforms, leaving a critical blind spot for SOC teams. This project closes that gap.

**What it does:**

- Extracts security-relevant events from SAP (failed logins, privilege escalations, RFC calls, basis transactions)
- Normalises and formats logs into **CEF (Common Event Format)**
- Pushes them to **Azure Log Analytics Workspace** via the REST API
- Triggers **KQL-based detection rules** in Azure Sentinel to fire alerts
- Visualises incidents in an **Azure Workbook dashboard**

---

## Architecture

```
┌─────────────────────────────────────────────────────┐
│                  SAP ERP System                     │
│  SM20 Audit Log · SU01 Auth · RFC calls · SE38      │
└──────────────┬──────────────────────────────────────┘
               │ SAP RFC / file export
               ▼
┌─────────────────────────────────────────────────────┐
│            Python Connector (this project)          │
│  log_parser.py · normaliser.py · cef_formatter.py   │
│  sentinel_pusher.py · scheduler (cron / daemon)     │
└──────────────┬──────────────────────────────────────┘
               │ HTTPS REST (Azure Data Collector API)
               ▼
┌─────────────────────────────────────────────────────┐
│           Azure Sentinel / Log Analytics            │
│  Custom log table: SAP_SecurityEvents_CL            │
│  KQL detection rules · Alert incidents              │
└──────────────┬──────────────────────────────────────┘
               │
       ┌───────┴────────┬──────────────┐
       ▼                ▼              ▼
  Azure Workbook    Email Alert    SOAR Playbook
  (Dashboard)    (Logic App)    (Auto-remediation)
```

---

## Tech Stack

| Layer | Technology | Why |
|---|---|---|
| Log source | SAP ERP (Developer trial) | Real SAP events |
| Connector | Python 3.10+ | Parsing, formatting, REST calls |
| Transport | Azure Data Collector API | Official log ingestion endpoint |
| SIEM | Azure Sentinel (free student tier) | 
| Query | KQL (Kusto Query Language) | Native Sentinel query language |
| Visualisation | Azure Workbook | Built-in, no extra tools needed |
| Optional | Power BI |

---

## Project Structure

```
sap-azure-sentinel/
│
├── README.md
├── requirements.txt
├── .env.example                  # Template for credentials (never commit .env)
├── config/
│   └── settings.yaml             # Log table names, field mappings
│
├── connector/
│   ├── __init__.py
│   ├── sap_extractor.py          # Reads SAP SM20 audit log (RFC or file)
│   ├── log_parser.py             # Parses raw SAP log format into dicts
│   ├── normaliser.py             # Maps SAP fields → standard schema
│   ├── cef_formatter.py          # Converts to CEF string format
│   └── sentinel_pusher.py        # POSTs to Azure Data Collector API
│
├── detection_rules/
│   ├── brute_force_login.kql     # 5+ failed logins in 10 min
│   ├── privilege_escalation.kql  # SU01 role changes
│   ├── suspicious_rfc.kql        # RFC calls to sensitive function modules
│   └── after_hours_access.kql    # Logins outside business hours
│
├── dashboard/
│   └── sap_workbook_template.json  # Azure Workbook ARM template
│
├── tests/
│   ├── test_parser.py
│   ├── test_normaliser.py
│   ├── test_cef_formatter.py
│   └── sample_logs/
│       └── sm20_sample.txt       # Anonymised SAP log samples for testing
│
├── docs/
│   ├── setup_azure.md            # Step-by-step Azure Sentinel setup
│   ├── setup_sap_trial.md        # How to get SAP Developer trial
│   └── screenshots/              # Dashboard screenshots
│
└── scripts/
    ├── run_connector.py          # Entry point (can be run as daemon)
    └── test_connection.py        # Verifies Azure + SAP connectivity
```

---

## Getting Started

### Prerequisites

- Python 3.10+
- Azure account (free student tier at [azure.microsoft.com/free/students](https://azure.microsoft.com/free/students))
- SAP Developer trial at [developers.sap.com](https://developers.sap.com) — free, no credit card
- Azure Sentinel workspace created (see `docs/setup_azure.md`)

### Installation

```bash
git clone https://github.com/YOUR_USERNAME/sap-azure-sentinel.git
cd sap-azure-sentinel
pip install -r requirements.txt
cp .env.example .env
# Edit .env with your Azure Workspace ID and Shared Key
```

### Configuration

```bash
# .env
AZURE_WORKSPACE_ID=your-workspace-id-here
AZURE_SHARED_KEY=your-shared-key-here
SAP_HOST=localhost          # or your SAP trial host
SAP_CLIENT=001
SAP_USER=your_sap_user
SAP_PASSWORD=your_sap_password
LOG_TABLE_NAME=SAP_SecurityEvents_CL
```

### Run

```bash
python scripts/test_connection.py   # Verify connectivity
python scripts/run_connector.py     # Start the connector
```

---

## Detection Rules

KQL examples included in `detection_rules/`:

**Brute force login detection:**
```kql
SAP_SecurityEvents_CL
| where EventType_s == "Failed_Login"
| summarize FailedCount = count() by User_s, bin(TimeGenerated, 10m)
| where FailedCount >= 5
| project TimeGenerated, User_s, FailedCount
```

**After-hours privileged access:**
```kql
SAP_SecurityEvents_CL
| where EventType_s == "Login_Success"
| where User_s in (privileged_users)
| where hourofday(TimeGenerated) !between (8 .. 18)
| project TimeGenerated, User_s, SourceIP_s
```

---

## Roadmap

- [x] Project structure and documentation
- [ ] SAP log extractor (SM20 file parser for trial environment)
- [ ] CEF normaliser and Azure REST pusher
- [ ] KQL detection rules (4 initial rules)
- [ ] Azure Workbook dashboard template
- [ ] Email alerting via Logic App
- [ ] Unit tests and CI (GitHub Actions)
- [ ] Power BI integration maybe;-)

---

## Skills Demonstrated

This project is built as part of my journey in M.Sc. in Cybersecurity (IU Berlin) and targets the following competency areas:

- **SIEM integration** — real-world log pipeline design
- **SAP security** — understanding of SAP audit architecture (SM20, SU01, RFC)
- **Cloud security** — Azure Sentinel, Log Analytics, Logic Apps
- **Python development** — OOP, REST API calls, log parsing
- **Threat detection** — KQL query writing for anomaly detection
- **GRC alignment** — detection rules map to ISO 27001 A.9 (Access Control) and A.12 (Operations Security)

---

## About

**JesweenS** — Cybersecurity M.Sc. student at IU International University of Applied Sciences, Berlin.

[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-0A66C2?logo=linkedin)](https://www.linkedin.com/in/jesween-s-420masterstudent)
[![GitHub](https://img.shields.io/badge/GitHub-babayega286-181717?logo=github)](https://github.com/babayega286)

---

## Disclaimer

This project uses a SAP Developer trial system and anonymised/synthetic log data. No production SAP data is used. All credentials are stored in a contained environment variables and never committed to the repository.
