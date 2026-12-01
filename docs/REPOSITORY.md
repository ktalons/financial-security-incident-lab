# Repository

What is in this repository, and where the lab could go next.

## Repository structure

```text
financial-security-incident-lab/
│
├── data/
│   └── incident-events.jsonl
│
├── generator/
│   └── generate_events.py
│
├── detections/
│   ├── detect_incident.py
│   ├── password-spray.yml
│   └── mailbox-forwarding-rule.yml
│
├── investigation/
│   ├── timeline.md
│   ├── evidence.md
│   └── scope-analysis.md
│
├── response/
│   ├── containment-checklist.md
│   └── incident-response-report.md
│
├── risk/
│   ├── executive-summary.md
│   └── regulatory-escalation.md
│
├── docs/
│   ├── README.md
│   ├── ARCHITECTURE.md
│   ├── DETECTIONS.md
│   ├── RESPONSE-AND-RISK.md
│   ├── REPOSITORY.md
│   └── detection-output.txt
│
├── assets/
│   ├── financial-incident-lab-banner.png
│   └── financial-incident-lab-mark-64.png
│
├── screenshots/
│   ├── generate_events.png
│   ├── detect_incident.png
│   └── correlated_incident.png
│
├── .gitignore
└── README.md
```

## Future improvements

Potential extensions include:

- Elastic/Kibana ingestion and dashboards
- Additional Sigma detections
- MFA and conditional-access telemetry
- Endpoint/EDR events
- Threat-intelligence enrichment
- Automated ATT&CK mapping
- Detection unit tests
- Additional BEC variants
- Third-party compromise scenarios

[Back to the documentation index](README.md)
