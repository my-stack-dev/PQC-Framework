# PostQuantumComputerReady 360 | Offline Evidence Workspace

**Discover. Evaluate. Verify. Migrate.**

This local MVP reviews saved TLS evidence. It does not scan websites, contact cloud services, or validate certificates itself. The original ZIP is unchanged.

## Start

Extract the ZIP into a writable folder. With Python 3.10 or newer already installed, open a terminal in the extracted folder:

- Windows 11: `py server.py`
- macOS or Linux: `python3 server.py`

Open http://127.0.0.1:8765 in Chrome. No package installation, sign-in, Docker, OpenSSL CLI, or internet is required. If the port is busy, add `--port 8766` and use the URL printed by the server. Press Ctrl+C to stop. Tested on Linux with Chrome; Windows and macOS commands were not run here.

1. Click **Load synthetic demo**. It saves two synthetic snapshots. Before has 3/3 conclusive recorded contexts; After has 1/2. A failed certificate trust observation is inconclusive even when a hybrid group was reported.
2. Open **Review snapshot** to inspect each path and download the sealed source or review JSON. The history survives a server restart and deduplicates the same SHA-256.
3. Open **Compare before & after**, then **Load synthetic demo**. It compares the same synthetic pair: 2/3 paths present on both sides, 2/3 matched contexts and 1/3 conclusive comparisons. It reports one classical-to-hybrid change and does not count the failed trust check or missing backup as migration success.
4. For your own assessment, use authorised saved TLS evidence in the format described in `comparison/README.md`. Import sealed JSON into the gallery; download the original sealed files to use them in the comparison view. The bundled `comparison/fixtures/tampered-synthetic.json` should be rejected. To recompute a source checksum independently, run `python3 comparison/verify.py your-file.json` (Windows: `py`).

Use `comparison/index.html` directly in Chrome for the portable, no-server comparison view. This view does not persist history. If your browser restricts local script or SHA-256 support, use the server.

## Interactive application map

Open **Application map** from either app view, or open `application-map.html` directly in a browser without starting Python. Expand the flow cards and menu index to see what each control does and where the data stays.

## Quantum framework

Open **Framework** from the workspace, or open `framework.html` directly in a current browser with its adjacent files. The browser does not connect to entered endpoints. The 72-entry catalogue comes from the supplied repository map and does not load those repositories at runtime. Links to primary references open only on user action.

- **Financial checklist:** three starter profiles (G7 guidance, FINMA guidance, EU DORA Article 6). It counts items you mark “Evidence recorded”; neither an unchecked item nor a non-applicability guess becomes a pass. Selections stay in this tab unless exported. This is not global regulatory coverage, a scope opinion, or certification.
- **Normalized evidence:** one UTF-8 `pqc-endpoint-evidence-1` JSON report (up to 256 KiB), TLS or SSH. See `examples/ssh-synthetic.json` for exact fields. For TLS use an `https://` endpoint label and `protocol: "TLS"`; use `ssh://` and `protocol: "SSH"` for SSH. The report host, port and protocol must match. `offered_key_exchange`, `negotiated_key_exchange` and `cipher` accept `null` when unavailable. `peer_verification` is `verified`, `failed` or `unknown`, as reported by the source. Review looks at exact known labels, not advertised-only claims or unknown algorithms. Do not include raw packets or sensitive fields.
- **OpenSSL brief TLS text:** tested against a labelled synthetic excerpt, not a vendor compatibility suite. Import a saved UTF-8 summary containing `CONNECTION ESTABLISHED`, `Protocol version: TLSv…`, optionally `Ciphersuite:` and `Negotiated TLS1.3 group:`. Supply capture time and tool version yourself, and match the endpoint label yourself. No identity check can be inferred from `Verification: OK` in the text; peer trust remains unknown. Do not import full transcripts or key material. Unrecognized output is not treated as proof. `examples/openssl-brief-synthetic.txt` uses `https://demo.example.invalid` as its demo label.
- **Not supported directly:** native testssl.sh, SSLyze, ssh-audit or arbitrary OpenSSL output. Normalise the allowed non-secret fields in your existing approved workflow. The sealed TLS comparator remains separate and its original format works unchanged.

`node --test test_framework.js` runs the framework rule tests. This framework reviews existing evidence only; the exact source, version and capture time are claims, not independently verified.

## Storage and limits

This is a single-user local workspace. Do not forward its port or run it as a shared service. Snapshots are stored unencrypted in `workspace.sqlite3` next to `server.py`, unless you use `--database` with another writable file path. The gallery lists the latest 100 saved snapshots. To reset the gallery, stop the server and move the database to an archive or delete it yourself. Browser downloads are separate copies. Keep confidential inputs under your own access controls, and never import secrets, keys, tokens or raw certificate dumps.

SHA-256 checks consistency against the included digest; anyone who rewrites a file can compute a new digest. It does not authenticate the collector, independently establish peer trust, or prove the data was measured. Group, certificate trust, and coverage are separate. No enterprise readiness score or compliance verdict is generated. There is no claim of RFC 8785 canonicalisation for this format.

See `docs/TOOL-REVIEW.md` for what was adopted or deferred from the 21 reference pages. See `docs/` for scope, the design and threat model, the repository review, and the PROJECT PQC regulatory design. These are not implemented cloud or regulatory capabilities.

## Test locally

`python3 -m unittest -v test_workspace` tests the loopback backend (use `py` on Windows). From `comparison/`, `python3 -m unittest -v` and `node --test test_evidence.js` run the optional original comparator regression suites; Node is only needed for running its JavaScript test suite.

## Diagram Presets and Adoption trends

**Diagram Presets** adapts all eight navigation themes from [PQ-Proof](https://g1mn.github.io/pqproof/?lang=en#sec-flow); each step says whether it is available or upstream only. Two checks run entirely offline:

- **Receipt digest:** select PQ-Proof `receipt.json` format 4 or 5 (up to 1 MiB). Recomputes the ID from the canonical JSON body excluding `receipt_id`. Does not check the artifact folder, recorded verdict, ruleset, or source authenticity. The bundled upstream test receipt is an example, not a new assessment.
- **Known-answer public outputs:** import `pqc-public-kat-outputs-1` JSON, with `param`, `version` and `records` of numbered hex outputs. `examples/pq-proof/` contains two fixtures: NTRU+ 768 (2026-01; public key and ciphertext) and HAETAE mode 2 (1.2.0; public key and signature). Exact field sets are enforced; do not include secret keys, seeds, or shared secrets. Per-case matches only cover submitted public fields within the five pinned cases per set. No execution, official conformance, or full KAT support.

**Adoption trends** accepts up to eight locally saved UTF-8 CSV/JSON files (16 MiB and 150,000 rows per file):

- Quantum Aether [`datasets/top1000-pqc-latest.csv`](https://github.com/moncef00327-cloud/quantum-aether) export structure: exact header `domain,sector,grade,post_quantum_kex,key_exchange_group,tls_version,week`, unquoted fields only, one week per file. Compare row totals and ML-KEM counts; missing groups are unknown. The dataset has no address list or coverage of unreachable attempts; neither those nor unreported domains are inferred. Compare only weeks with sufficiently similar cohorts and methodology. Data source: Quantum Aether Observatory, CC BY 4.0 as stated in the supplied dataset notice; no source dataset is redistributed here.
- Normalized `pqc-adoption-addresses-1` JSON: `schema`, `period` (`YYYY-Wnn`), `scope` (a stable label), `kind` (`imported` or `synthetic`), and `observations` (objects with `address_label` and `group`, `null` if unknown). Choose non-sensitive stable labels before import. Comparison uses retained labels only, separates new/missing/inconclusive observations, and does not expose labels in the aggregate export. The same scope label does not itself prove the measurement conditions were held constant.

The pages can be opened from the local workspace or from disk beside their files. No network requests, scheduling, collection or runtime calls to upstream. Open-source credits: PQ-Proof (g1mn, MIT; supplied 0.14.0.dev0 snapshot), its KAT contributors (third-party notices), and Quantum Aether (moncef00327-cloud, MIT source and CC BY 4.0 datasets). See `notices/`. Full upstream source scanners, CBOM generation, automatic probes, full receipt-folder verification, and external audits are not included.

Run `node --test test_presets.js test_trends.js` for the new tools' tests.
