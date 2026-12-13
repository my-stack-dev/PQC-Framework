# PostQuantumComputerReady 360 | Product scope

The product goal is to help teams inventory cryptography, review migration evidence and organise remediation. The delivered milestone is a single-user offline evidence workspace built on the v0.2 before-and-after comparator, following the request to work offline. It is not the original live-checker milestone or production SaaS.

| Delivered | How to check it |
|---|---|
| Local landing page, history and snapshot detail | Start on loopback with stock Python and load the labelled demo. Restart and check history is retained. |
| Versioned deterministic TLS evidence review | Review group and trust separately; failed or unknown trust and unmeasured groups remain inconclusive. |
| Sealed snapshot import and export | Import a valid snapshot and compare its digest; a modified fixture is rejected. |
| Migration comparison and JSON export | Compare contexts using the same path, vantage, offer and trust profile; show missing or mismatched contexts. |
| Documented design | See architecture, threat model, candidate integrations and PROJECT PQC regulatory design. |

Not delivered: live measurement, CBOM/SARIF generation, enterprise scores, Azure or Kubernetes collection, Entra ID, tenancy, automated discovery, cloud deployment, KAT validation, alerts, and legal applicability or compliance decisions. A later offline expansion could accept independently collected, schema-validated inventory and KAT result packages. Only after those adapters are validated should their data affect coverage or any versioned score. Cloud and regulatory modules remain design work.
