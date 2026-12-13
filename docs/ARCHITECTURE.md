# PostQuantumComputerReady 360 | Architecture

## Implemented, offline

```text
Browser -> localhost HTTP -> size limit / strict snapshot validation / SHA-256
                                      -> SQLite (local saved snapshots)
                                      -> TLS review policy qr-tls-review-1
                                      -> source and review JSON downloads
Browser comparison -> local file selection -> context match and comparison JSON
```

The gallery uses a Python standard-library HTTP server and SQLite. No packages, external scripts, database connections or outbound collector paths. The comparator can also open directly from disk and works in memory. Readiness is not inferred from a cipher suite. Neither signature negotiation nor chain algorithms can be inferred from a saved group and trust result. See the PRD and threat model for boundaries.

## Enterprise target, design only

The logical diagram separates portal, API and identity, intake/orchestration, evidence adapters, deterministic policy evaluation and storage. Retain typed adapters and preserve their evidence source; keep technical checks separate from human approval and regulatory applicability. The regulatory model reuses evidence via versioned human-reviewed controls, with no live legal conclusions in this release.

The Azure deployment diagram names Front Door/WAF, a Next.js portal, FastAPI on Container Apps or AKS, Service Bus, isolated collectors, PostgreSQL, Blob Storage, Key Vault and Azure Monitor. These are target components, not deployed or tested. Cloud identity, tenancy and residency would require their own control design and validation. Any approved connected ingestion should be separable from offline review, with no startup calls or background dependency in the local product.
