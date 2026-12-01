![Financial Security Incident Lab: account takeover and BEC, synthetic data](assets/financial-incident-lab-banner.png)

[![License: MIT][license-badge]][license]
[![Python 3][python-badge]][python]
[![Sigma rules][sigma-badge]][sigma]
[![Synthetic data only][synthetic-badge]](#what-the-incident-is)

**A synthetic financial-sector security lab for detection engineering, incident correlation, investigation, response, and cybersecurity risk communication.**

It follows one simulated account takeover and Business Email Compromise (BEC) incident from raw events to a regulatory-escalation assessment. The core lab uses Python 3 and the standard library only.

> **Safety:** All identities, domains, IP addresses, organizations, logs, and incident activity used in this project are fictional. No production systems, credentials, customer information, or real financial institution data are used.

## What the incident is

The simulated attack begins with password spraying against multiple fictional employee identities. One targeted identity is successfully authenticated from the same source and is then used to create external mailbox forwarding, hide payment-related messages with an inbox rule, and send updated payment instructions to internal financial personnel.

## Detection result

The lab generates a controlled account-takeover scenario, produces five independent security findings, and correlates related authentication and mailbox activity into a **critical, high-confidence BEC incident**.

![Critical correlated incident](screenshots/correlated_incident.png)

```text
Type:       account_takeover_bec
Severity:   CRITICAL
Confidence: HIGH
User:       j.smith@summitcu.example
Source IP:  203.0.113.50
```

[View full detection output screenshot](screenshots/detect_incident.png)  
[View raw detection output](docs/detection-output.txt)

## Status

| Area | Page |
|---|---|
| Investigation | [Timeline](investigation/timeline.md), [evidence](investigation/evidence.md), [scope analysis](investigation/scope-analysis.md) |
| Response | [Containment checklist](response/containment-checklist.md), [incident response report](response/incident-response-report.md) |
| Risk | [Executive summary](risk/executive-summary.md), [regulatory escalation](risk/regulatory-escalation.md) |

## Quick start

```bash
git clone https://github.com/ktalons/financial-security-incident-lab.git
cd financial-security-incident-lab
```

```bash
python generator/generate_events.py
python detections/detect_incident.py
```

<details>
<summary>Virtual environment and expected output</summary>

A virtual environment is optional but recommended for local development.

```bash
python3 -m venv .venv
source .venv/bin/activate
```

`generate_events.py` should print:

```text
[+] Generated 14 synthetic events
[+] Scenario: password spray -> account takeover -> BEC activity
```

Expected outcome from `detect_incident.py`:

```text
Detection finding count: 5

Severity:   CRITICAL
Confidence: HIGH
Type:       account_takeover_bec
```

</details>

## What it does

- Generates synthetic ECS-style security telemetry
- Detects password spray and mailbox rules, with two Sigma rules
- Correlates multiple events into a high-confidence security incident
- Reconstructs the timeline, analyzes evidence, and scopes the incident
- Documents containment and incident response
- Translates technical findings into business and regulatory risk

## How the detection thinks

A suspicious event is not automatically an incident. The engine reports five separate findings, then raises confidence only when the same source fails against multiple identities, succeeds on one of them, and creates external mailbox forwarding.

<details>
<summary>MITRE ATT&CK mapping</summary>

| Scenario Behavior | MITRE ATT&CK | Tactic |
|---|---|---|
| Password spraying against multiple identities | T1110.003 - Password Spraying | Credential Access |
| Successful use of compromised credentials | T1078 - Valid Accounts | Initial Access / Persistence / Privilege Escalation / Defense Evasion |
| External mailbox forwarding | T1114.003 - Email Forwarding Rule | Collection |

The mapping is intentionally limited to behavior directly supported by the synthetic evidence rather than assigning techniques simply to increase coverage.

</details>

<details>
<summary>Key takeaways from the lab</summary>

- **Correlation changes confidence.** Individual alerts may be ambiguous; related activity provides stronger evidence.
- **Scope must be evidence-driven.** One confirmed compromised identity does not prove that only one identity was affected.
- **Containment is not recovery.** Disabling an account stops immediate access but does not establish that all persistence or downstream impact has been resolved.
- **Technical findings must translate into risk.** Security telemetry matters because of what it may allow an adversary to do to business processes, financial operations, and sensitive information.
- **Uncertainty should remain explicit.** Potential impact should never be represented as confirmed impact without supporting evidence.

</details>

## Documentation

- [Architecture](docs/ARCHITECTURE.md): the pipeline, scenario, synthetic telemetry, and attack timeline
- [Detections](docs/DETECTIONS.md): the five findings, correlation, Sigma rules, and detection philosophy
- [Response and risk](docs/RESPONSE-AND-RISK.md): investigation, containment, and regulatory escalation

<details>
<summary>Design, reference, and project records</summary>

- [Documentation index](docs/README.md)
- [Repository structure and future improvements](docs/REPOSITORY.md)
- [Raw detection output](docs/detection-output.txt)
- [Incident timeline](investigation/timeline.md), [evidence](investigation/evidence.md), and [scope analysis](investigation/scope-analysis.md)
- [Containment checklist](response/containment-checklist.md) and [incident response report](response/incident-response-report.md)
- [Executive risk summary](risk/executive-summary.md) and [regulatory escalation](risk/regulatory-escalation.md)

</details>

## Archived

This project is finished and archived on GitHub as a read-only portfolio piece, so it does
not take issues or pull requests. For questions or corrections, reach me through the
[contact page](https://ktalons.github.io/contact/).

## Follow along

<img src="assets/financial-incident-lab-mark-64.png" width="20" align="top" alt=""> Project page: <https://ktalons.github.io/projects/financial-security-incident-lab/><br>
<img src="assets/financial-incident-lab-mark-64.png" width="20" align="top" alt=""> Blog posts: <https://ktalons.github.io/blog/><br>
<img src="assets/financial-incident-lab-mark-64.png" width="20" align="top" alt=""> Main site: <https://ktalons.github.io/><br>
<img src="assets/financial-incident-lab-mark-64.png" width="20" align="top" alt=""> LinkedIn: <https://www.linkedin.com/in/ta1ons/>

## License

Released under the [MIT License](LICENSE).

This repository is an educational cybersecurity project. All organizations, identities, email addresses, IP addresses, logs, and incident activity are synthetic and intentionally fictional. This project is not affiliated with or representative of any real financial institution.

[license]: LICENSE
[license-badge]: https://img.shields.io/badge/license-MIT-blue
[python]: https://www.python.org/
[python-badge]: https://img.shields.io/badge/python-3%20(stdlib%20only)-3776AB
[sigma]: detections/
[sigma-badge]: https://img.shields.io/badge/detections-Sigma-informational
[synthetic-badge]: https://img.shields.io/badge/data-synthetic%20only-success
