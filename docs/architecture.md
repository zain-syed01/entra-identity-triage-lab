# Architecture

This lab is an **Entra ID identity triage** project with light IAM for the automation identity. It is not a SIEM rebuild.

## Components

1. **Terraform** creates a resource group, Entra app registration / service principal, Graph application permissions, and Reader RBAC on the lab resource group.
2. **Python CLI** authenticates with client credentials, reads Microsoft Graph identity signals, runs detection rules, and writes a local incident summary.
3. **Fixtures + pytest** let the detection engine run offline without Azure credentials.

## Data flow

```text
Entra sign-in / audit / risk signals (Graph)
        |
        v
  graph_client.py  ----(or fixtures/)---->
        |
        v
  detections/rules.py
        |
        v
     triage.py  --> output/incident_summary.md + .json
        |
        +--> iam_summary.py (least-privilege posture section)
```

## Why this is a cloud identity lab

- No VMs, agents, or endpoint collectors.
- Focus is Entra ID, Microsoft Graph, and a least-privilege automation identity.
- Output is an analyst-style triage report, not a SIEM dashboard.
