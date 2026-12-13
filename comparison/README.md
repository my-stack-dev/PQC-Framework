# PostQuantumComputerReady 360 | Offline comparison

Local, offline TLS 1.3 evidence comparison, built from the supplied v0.1 prototype. This build keeps the local dashboard and Python evidence-integrity workflow. It replaces the old live TLS assessment route with file import and before/after comparison. No endpoint scanning, external requests, background collection, OpenSSL execution, or cloud services are included. The original ZIP was not changed.

## Start here

1. Extract the ZIP. Keep the files together.
2. Open `index.html` in a current desktop browser. Direct opening was checked in Chrome. If your browser blocks local scripts or SHA-256 for `file:` pages, run `py server.py` (Windows) or `python3 server.py` (Linux/macOS) in the extracted folder, then open `http://127.0.0.1:8765`. The optional viewer requires Python 3.10+ and serves only the local app assets. Stop it with Ctrl+C. Do not forward the port.
3. Click **Load synthetic demo**. Expect 2/3 paths measured in both snapshots, 2/3 matched observation contexts and 1/3 conclusive comparisons. The primary ingress shows a classical-to-hybrid change. The partner gateway shows a hybrid group but fails the certificate trust check; its comparison is inconclusive. The backup ingress has no after observation.
4. Click **Clear workspace**. Import `fixtures/before-synthetic.json` under Before and `fixtures/after-synthetic.json` under After. Expect the same result. Import `fixtures/tampered-synthetic.json` into After and confirm it is rejected for a SHA-256 mismatch and the previous comparison disappears.
5. For a valid pair use **Export comparison JSON** to save the result and the two source digests. Keep the original input files with the report. Reloading the page clears the workspace.

App code, comparison logic and demo are local. No package install is needed to use the browser app. No data is stored by the optional local viewer. The browser and OS may retain normal download or recent-file history.

## Bring your own evidence

Start with `fixtures/before-raw.json` and `fixtures/after-raw.json` as examples of the raw schema. For genuine observations create new JSON from authorised, saved collector results; don't relabel demo values. Never include credentials, tokens, keys, or raw certificate dumps. This build cannot collect or independently validate those observations. It checks the package and compares what it claims.

| Field | Meaning |
|---|---|
| `schema` | `qr-tls-snapshot-1` |
| `kind` | `synthetic` for fixtures or `observed` for saved observations; cannot mix kinds |
| `target` | Lowercase DNS hostname (no scheme, port, or URL); use the same hostname on both sides |
| `captured_at` | UTC timestamp of the snapshot, `YYYY-MM-DDTHH:MM:SSZ`; After must be later |
| `source` | Human-readable collector and version or reference ID, as printable ASCII |
| `observations[].path`, `vantage` | Stable path and vantage identifiers agreed across snapshots. Include the routing/address and collection vantage in your evidence record so equal labels mean the same actual setup. |
| `offer`, `trust_profile` | Stable labels for the exact client group offer and for certificate hostname/CA verification settings. Change the label if the relevant setup changed. |
| `handshake` | `tls13_complete` or `inconclusive` |
| `group` | Exact group reported by the collector or `null`; do not use a cipher suite as a group |
| `trust` | `verified` (chain and hostname passed), `failed`, or `unknown`. Do not infer trust from a successful TLS handshake alone. |

Use printable ASCII for text fields, 1 to 100 records per snapshot, and at most 256 KiB per sealed file. Duplicate observation contexts are rejected. The examples and commands assume an extracted directory and UTF-8 JSON. The commands below use Python 3.10+; on Windows replace `python3` with `py`. For Windows use Command Prompt for output redirection to avoid PowerShell's version-dependent output encoding.

```sh
python3 verify.py --seal before-raw.json > before.json
python3 verify.py --seal after-raw.json > after.json
python3 verify.py before.json
python3 verify.py after.json
```

The CLI and browser use SHA-256 over the same compact JSON payload with sorted keys and UTF-8 bytes (all allowed payload strings are printable ASCII). This is a version-specific format, not RFC 8785. The package is `{canonical, sha256}`. The browser can integrity-check a genuine v0.1 `{evidence, canonical, sha256}` file but does not promote it into a comparison: it lacks required path/vantage/offer/trust-profile context. A checksum can be recalculated after edits. Keep the source separately and authenticate or sign evidence before relying on it beyond this prototype.

## How results are decided

- Coverage is relative to the union of observed contexts, not the whole network. Matching path and vantage is reported separately from matching the full context including client offer and certificate trust profile. Changing these settings creates unmatched contexts.
- A conclusive context comparison requires a completed TLS 1.3 handshake, verified reported trust and a recognised explicit group in both snapshots. Policy `qr-tls-groups-2` recognises the three RFC 10024 hybrid groups, three registered pure ML-KEM group names and explicitly lists obsolete Kyber draft names. Obsolete and unclassified names stay inconclusive. The exact reported name is preserved. An observed classical group does not prove hybrid support is absent.
- An observed hybrid group says nothing here about PQC CertificateVerify signatures, certificate-chain signature algorithms, algorithm conformance or deployment outside the compared contexts. This app makes no enterprise readiness, validation, or compliance claim.

## What is implemented

```text
Saved before/after JSON or bundled synthetic fixtures
                 |
      Browser: local schema + SHA-256 checks
                 |
      Match context and compare group/trust
                 |
      Local display and comparison JSON export
```

The optional loopback viewer serves the app's static files only; there is no `/api/session` or `/api/tls` functionality and no calls to OpenSSL. The architecture diagram for the original live prototype does not describe this build. PQ-Proof was a research reference for evidence-first methodology, not a dependency. Other tools discussed in the brief and candidate list were not bundled, executed or validated as integrations. Inventory, live assessment, algorithm lab, cloud and Kubernetes discovery, signed provenance and production access controls are outside this stage.

## Regression tests

Run `python3 -m unittest -v` (Python 3.10+) and `node --test test_evidence.js` (Node 22). These test local fixtures, offline verdict rules and the static-only loopback viewer. They do not test a real endpoint or certificate chain.
