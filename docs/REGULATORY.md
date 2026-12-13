# PostQuantumComputerReady 360: PROJECT PQC: Financial Regulatory Intelligence Design

Version 1.0: 2026-12-13. Source: the user's PROJECT PQC document received 2026-12-13 (kept in project records). This document designs the regulatory data model into the platform architecture now so jurisdiction profiles slot in later phases without rework. Phase 1 code does not implement these modules; the schema-level foundations are marked where they exist.

## 1. Scope of the extension

A global financial regulatory intelligence layer over the existing deterministic engine: a catalogue of 40+ jurisdictions and 80+ frameworks, a classification and applicability engine, a global deadline tracker, assessment profiles (FINMA, PCI DSS, SWIFT and others), common-control harmonisation (one technical finding maps to many regulations), a regulatory intelligence ingestion pipeline, financial-sector scoring and a Global Regulatory Intelligence dashboard.

## 2. Safeguards (binding rules for every phase)

1. Regulatory instruments remain **candidates** until verified against official sources (see the source registry, section 6).
2. Drafts, consultations and proposed instruments never produce binding verdicts; the UI displays binding, advisory, proposed and experimental requirements separately.
3. Unknown or missing evidence never counts as a pass: the same rule as the technical engine.
4. Every regulatory mapping requires qualified human approval before it can affect a verdict.
5. Technical PQC readiness is never presented as legally equivalent to regulatory compliance.
6. A high aggregate maturity score must not conceal a critical regulatory control gap (independent per-domain scores with gates).
7. Previous assessments are reproducible under historical rule versions; regulatory change events flag potentially affected findings without silently changing them.
8. Confidential financial data stays within approved processing boundaries; no legal compliance is inferred from an Azure resource's geography.

## 3. Data model (designed now, tables created as profiles land)

```text
jurisdictions(id, name, iso_codes, region)
authorities(id, jurisdiction_id, name, official_domain)
frameworks(id, authority_id, name, status binding|advisory|proposed|experimental)
documents(id, framework_id, title, language, original_text_ref)
document_versions(id, document_id, version_label, effective_date, supersedes_id)
applicability_rules(id, framework_id, institution_types[], criteria_json)
requirements(id, framework_id, article_ref, classification, pqc_relevance direct|indirect,
               effective_date, deadline_type binding|advisory|internal, assessment_method,
               required_evidence, rule_version, confidence, reviewer, approval_status,
               last_verified_at, source_url)
controls(id PQC-001..PQC-025, name, evaluation_method)          -- common control objectives
technical_rules(id, control_id, engine_rule_ref, rule_version)  -- link to deterministic engine rules
regulatory_mappings(id, requirement_id, control_id, approved_by, approved_at, status)
deadlines(id, framework_id, milestone, date, type binding|advisory|proposed, source_url)
source_registry(id, authority_id, url, verification_method, last_verified_at)
change_events(id, requirement_id, detected_at, summary, affects_findings bool)
control_owners(id, tenant_id, control_id, owner)
evidence_records(id, tenant_id, control_id, assessment_id nullable, kind, ref)
assessment_results(id, tenant_id, profile_id, control_id, status pass|fail|inconclusive|na,
                   evidence_ref, rule_version, assessed_at)
manual_approvals(id, tenant_id, subject_type, subject_id, approver, decision, at, note)
exceptions(id, tenant_id, control_id, justification, expires_at, approved_by)
remediation_plans(id, tenant_id, finding_ref, owner, target_date, acceptance_criteria)
```

The offline release implements local history, versioned evidence review and recomputable hashes. The model above is a design, not implemented tables. There is no tenant isolation, regulatory review workflow or live source ingestion in this release. FINMA, PCI DSS and SWIFT are proposed profile tracks only.

## 4. Common-control harmonisation

The 25 common controls (PQC-001..PQC-025 from the source document) are the join point: technical findings produced by the deterministic engine reference `technical_rules`; each requirement maps to controls through human-approved `regulatory_mappings`. One verified observation therefore supports many controls, and one control supports many frameworks, without re-scanning.

## 5. Financial-sector scoring (Phase 2+)

Independent scores, each with its own coverage metric: technical PQC readiness, regulatory control alignment, inventory completeness, HNDL risk, crypto-agility, payment-system resilience, third-party readiness, migration programme maturity, business service exposure, evidence confidence, deadline readiness. Gates: a failed binding requirement with a past deadline caps the regulatory alignment classification.

## 6. Official source registry

Proposed starting points from the project brief (not verified as individual legal instruments): bis.org, fsb.org, iosco.org, iaisweb.org, finma.ch, fedlex.admin.ch, plus per-jurisdiction official domains (EBA, ECB, PRA, FCA, OSFI, MAS, HKMA, SAMA, CBUAE, RBI, PCI SSC, SWIFT). An instrument only leaves candidate status after its text is verified against one of these official domains; the verification URL and timestamp are stored on the requirement.

## 7. Ingestion pipeline (Phase 3+)

Separate connected editorial process with read-only source retrieval (not an offline application background job) → change detection against stored document versions → `change_events` → human review queue → approved updates version new requirements/mappings. No unreviewed change may alter a verdict. The pipeline never scrapes non-registry sources for binding content.

## 8. Dashboard (Phase 3+)

Global Regulatory Intelligence section: jurisdiction selector, framework catalogue, multi-jurisdiction assessment, applicability assessment, control matrix, deadline calendar, change monitoring, heatmaps, gap analysis, regulatory risk register, third-party exposure, payment-system assessment, board reporting, audit evidence portal. Demonstration values are labelled as such; the illustrative figures in the source document (e.g. "FINMA 82%") are demo data, not assessments.
