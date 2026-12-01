# Response and risk

How the lab carries the correlated incident into investigation, containment, and business-risk communication.

## Investigation, response and risk

The lab carries the correlated incident beyond alert generation into investigation, containment, and business-risk communication.

| Area | Artifact |
|---|---|
| Timeline Reconstruction | [`investigation/timeline.md`](../investigation/timeline.md) |
| Evidence Assessment | [`investigation/evidence.md`](../investigation/evidence.md) |
| Scope Analysis | [`investigation/scope-analysis.md`](../investigation/scope-analysis.md) |
| Containment Checklist | [`response/containment-checklist.md`](../response/containment-checklist.md) |
| Incident Response Report | [`response/incident-response-report.md`](../response/incident-response-report.md) |
| Executive Risk Summary | [`risk/executive-summary.md`](../risk/executive-summary.md) |
| Regulatory Escalation | [`risk/regulatory-escalation.md`](../risk/regulatory-escalation.md) |

The investigation intentionally distinguishes:

- **Confirmed evidence**
- **Potential impact**
- **Unresolved scope**
- **Recommended response actions**

For example:

```text
Potential Financial Impact: High
Confirmed Financial Loss:   None identified
```

This prevents possible impact from being presented as established fact.

## Incident response

The synthetic response telemetry confirms two immediate containment actions:

- Active sessions were revoked
- The affected account was disabled

Those actions reduce immediate unauthorized access but do **not** establish that the incident is fully contained.

Additional investigation would still be required to determine whether:

- Other identities were compromised
- Additional malicious sessions exist
- Sensitive information was exposed
- Fraudulent transactions occurred
- Endpoint compromise or other persistence exists

## Regulatory escalation

The project includes a simulated regulatory-escalation assessment to demonstrate how an analyst can identify potential reporting considerations without making unsupported legal conclusions.

The analyst's role is framed as:

1. Identify facts
2. Preserve evidence
3. Assess technical impact
4. Document uncertainty
5. Escalate potential regulatory implications
6. Support authorized decision-makers with accurate incident information

See [`risk/regulatory-escalation.md`](../risk/regulatory-escalation.md).

[Back to the documentation index](README.md)
