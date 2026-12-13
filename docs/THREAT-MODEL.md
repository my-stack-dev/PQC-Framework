# PostQuantumComputerReady 360 | Threat model

| Risk | Current protection | Residual risk |
|---|---|---|
| Unexpected traffic or collection | Loopback listener only; no outbound calls, subprocesses or scan routes | A user can still share exported data independently. |
| Cross-origin access or local server misuse | Exact Host, cross-site and Origin rejection, private mutation header, no permissive CORS; no framing | Local processes and users of the same OS account are within the trust boundary. Not shared-service authentication. |
| Malicious input | 256 KiB limit, explicit JSON schema, duplicate keys rejected by backend, parameterised SQLite, plain-text rendering, no archive parsing or executable uploads | A local user may fill disk over time. Do not expose the listener. |
| Misleading or corrupted evidence | Digest recomputation, synthetic indicators, context checks, no fallback inference or silent credit for unknown evidence | A valid digest can be recomputed by a dishonest collector. Preserve original trusted acquisition records. |
| Leakage at rest | Local storage only; browser sends only selected files to loopback | SQLite and exports are not encrypted by this app. User controls file permissions and retention. |

Before enterprise use, design and test identity, tenant boundaries, authenticated evidence provenance, encryption, retention and audited approvals. The financial catalogue must preserve original source versions, distinguish proposals from binding instruments, and require qualified human review of mappings. No enterprise or legal assurance is claimed here.
