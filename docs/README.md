# Documentation

Every page in this repository, grouped by what you want to do. Start with the root [README](../README.md) for the one-screen overview.

## Using

| Page | What it covers |
|---|---|
| [Architecture](ARCHITECTURE.md) | The pipeline, the simulated attack, the synthetic telemetry, and the attack timeline |
| [Detections](DETECTIONS.md) | The five findings, correlation, the two Sigma rules, ATT&CK mapping, and the detection philosophy |

## Reference

| Page | What it covers |
|---|---|
| [Response and risk](RESPONSE-AND-RISK.md) | How the lab carries the incident into investigation, containment, and risk communication |
| [Repository](REPOSITORY.md) | The file tree and the list of possible extensions |
| [Raw detection output](detection-output.txt) | Captured output of `detections/detect_incident.py` |

## Project records

The writeup itself: the investigation, the response, and the risk pages.

| Page | What it covers |
|---|---|
| [Timeline](../investigation/timeline.md) | Event-by-event reconstruction of the incident |
| [Evidence](../investigation/evidence.md) | The evidence behind each finding and the correlated incident |
| [Scope analysis](../investigation/scope-analysis.md) | Whether the compromise is limited to one identity |
| [Containment checklist](../response/containment-checklist.md) | Confirmed and recommended containment, review, and recovery steps |
| [Incident response report](../response/incident-response-report.md) | The full response report, from initial access to lessons learned |
| [Executive risk summary](../risk/executive-summary.md) | Business risk, priorities, and decision points for management |
| [Regulatory escalation](../risk/regulatory-escalation.md) | Reporting considerations and the analyst's escalation path |
