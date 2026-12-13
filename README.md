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

## Storage and limits

This is a single-user local workspace. Do not forward its port or run it as a shared service. Snapshots are stored unencrypted in `workspace.sqlite3` next to `server.py`, unless you use `--database` with another writable file path. The gallery lists the latest 100 saved snapshots. To reset the gallery, stop the server and move the database to an archive or delete it yourself. Browser downloads are separate copies. Keep confidential inputs under your own access controls, and never import secrets, keys, tokens or raw certificate dumps.

SHA-256 checks consistency against the included digest; anyone who rewrites a file can compute a new digest. It does not authenticate the collector, independently establish peer trust, or prove the data was measured. Group, certificate trust, and coverage are separate. No enterprise readiness score or compliance verdict is generated. There is no claim of RFC 8785 canonicalisation for this format.

See `docs/TOOL-REVIEW.md` for what was adopted or deferred from the 21 reference pages. See `docs/` for scope, the design and threat model, the repository review, and the PROJECT PQC regulatory design. These are not implemented cloud or regulatory capabilities.

## Test locally

`python3 -m unittest -v test_workspace` tests the loopback backend (use `py` on Windows). From `comparison/`, `python3 -m unittest -v` and `node --test test_evidence.js` run the optional original comparator regression suites; Node is only needed for running its JavaScript test suite.
