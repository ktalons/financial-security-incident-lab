# Architecture

How the lab is built: the pipeline, the simulated attack, the synthetic telemetry, and the attack timeline.

## Architecture

```mermaid
flowchart LR
    A[generate_events.py] --> B[incident-events.jsonl]
    B --> C[detect_incident.py]

    C --> D1[Password Spray]
    C --> D2[Successful Login After Failures]
    C --> D3[External Mail Forwarding]
    C --> D4[Suspicious Inbox Rule]
    C --> D5[Suspicious Payment Email]

    D1 --> E[Correlation Engine]
    D2 --> E
    D3 --> E

    E --> F[Critical Account Takeover / BEC]

    F --> G[Investigation]
    F --> H[Incident Response]
    F --> I[Risk Assessment]

    G --> G1[Timeline]
    G --> G2[Evidence]
    G --> G3[Scope Analysis]

    H --> H1[Containment]
    H --> H2[Recovery]

    I --> I1[Executive Summary]
    I --> I2[Regulatory Escalation]
```

## Scenario

The simulated attack begins with **password spraying against multiple fictional employee identities**.

One targeted identity is successfully authenticated from the same source and is subsequently used to:

1. Create external mailbox forwarding
2. Create an inbox rule designed to conceal payment-related messages
3. Send updated payment instructions to internal financial personnel

The project intentionally treats these behaviors as separate findings before correlating them into a higher-confidence incident.

```text
Password Spray
      |
      v
Successful Authentication
      |
      v
Account Takeover
      |
      +--> External Mail Forwarding
      |
      +--> Suspicious Inbox Rule
      |
      +--> Payment-Related Email
      |
      v
Detection Correlation
      |
      v
Critical BEC Incident
      |
      +--> Investigation
      +--> Containment
      +--> Risk Assessment
      +--> Regulatory Review
```

## Synthetic telemetry

The event generator creates a deterministic **14-event incident timeline** using fictional identities and documentation-only network resources.

The dataset uses:

- `.example` domains
- RFC 5737 documentation IP ranges
- Fictional user identities
- ECS-style nested fields including:
  - `event.action`
  - `event.outcome`
  - `event.dataset`
  - `user.email`
  - `source.ip`

The dataset is stored as JSON Lines:

```text
data/incident-events.jsonl
```

Each line represents one independent security event.

![Synthetic event generation](../screenshots/generate_events.png)

## Attack timeline

| Time UTC | Activity | Assessment |
|---|---|---|
| 15:00 | Normal authentication | Establishes baseline activity |
| 15:14 | Password spray begins | Multiple identities targeted from one source |
| 15:18 | `j.smith` targeted | Future compromised identity enters attack sequence |
| 15:20 | Repeated authentication failure | Continued targeting |
| 15:21 | Successful authentication | Potential valid-account compromise |
| 15:27 | External forwarding created | BEC collection/persistence behavior |
| 15:31 | Inbox concealment rule created | Payment-related messages hidden |
| 15:42 | Updated payment instructions sent | Potential fraudulent activity |
| 15:47 | Correlation alert generated | Combined behavior escalated |
| 15:57 | Sessions revoked | Containment begins |
| 15:58 | Account disabled | Immediate unauthorized access stopped |

See the full [incident timeline](../investigation/timeline.md) for the complete reconstruction.

[Back to the documentation index](README.md)
