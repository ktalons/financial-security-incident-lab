# Detections

How the Python detection engine and the Sigma rules work, and the thinking behind them.

## Detection engineering

The Python detection engine identifies five independent findings:

1. **Password Spray**
2. **Successful Login After Failures**
3. **External Mail Forwarding**
4. **Suspicious Inbox Rule**
5. **Suspicious Payment Email**

A key design goal is to distinguish **suspicious events** from a **confirmed incident**.

For example, failed authentication or mailbox forwarding may each have legitimate explanations when viewed independently.

Confidence increases when the same source:

1. Fails authentication against multiple identities
2. Successfully authenticates to one of those identities
3. Creates external mailbox forwarding for the compromised account

The correlation engine therefore escalates the combined behavior to:

```text
account_takeover_bec
Severity: CRITICAL
Confidence: HIGH
```

## Sigma detection rules

Two Sigma-format detection artifacts are included.

### Password spray

[`detections/password-spray.yml`](../detections/password-spray.yml)

Uses a `value_count` correlation to identify failed authentication from one source IP against four or more distinct user identities within ten minutes.

### Mailbox forwarding

[`detections/mailbox-forwarding-rule.yml`](../detections/mailbox-forwarding-rule.yml)

Detects creation of mailbox forwarding configuration for additional analyst review.

The Python detection engine performs additional context-aware analysis, including comparing the mailbox owner's domain against the forwarding destination.

> **Note:** These Sigma rules use synthetic log sources and ECS-style fields. Production deployment would require appropriate field mapping for the target SIEM and validation of backend correlation support.

## MITRE ATT&CK mapping

| Scenario Behavior | MITRE ATT&CK | Tactic |
|---|---|---|
| Password spraying against multiple identities | T1110.003 - Password Spraying | Credential Access |
| Successful use of compromised credentials | T1078 - Valid Accounts | Initial Access / Persistence / Privilege Escalation / Defense Evasion |
| External mailbox forwarding | T1114.003 - Email Forwarding Rule | Collection |

The mapping is intentionally limited to behavior directly supported by the synthetic evidence rather than assigning techniques simply to increase coverage.

## Detection philosophy

> **A suspicious event is not automatically an incident.**

- Individual alerts provide evidence.
- Correlation provides context.
- Investigation establishes scope.
- Response reduces risk.
- Documentation communicates what is known and what remains uncertain.

[Back to the documentation index](README.md)
