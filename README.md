# TLS Migration Workbench

Reproduce a TLS 1.3 migration from X25519 to X25519MLKEM768, inspect negotiated groups, and verify failure behavior before planning a service rollout.

Version 0.1.0 is a **controlled migration lab**, not a production scanner or a cryptographic certification product. Every recorded connection is a real OpenSSL client/server exchange over TCP. No model, generated benchmark dataset, or external service is involved.

## Run

Python 3.12+ and OpenSSL 3.5+ with X25519MLKEM768 support are required.

```sh
python -m tls_workbench --output .runtime/latest
python -m unittest discover -s tests -v
```

Open `.runtime/latest/report.html`; inspect `report.json` for raw evidence and hashes. Set `OPENSSL_BIN` or pass `--openssl /path/to/openssl` when multiple installations exist. The command exits 0 only when all six observed outcomes match expectations, 1 for a failed matrix, and 2 for an execution prerequisite failure. No installation of Python dependencies is needed to run from the checkout.

Windows example:

```powershell
$env:OPENSSL_BIN = 'C:/Program Files/Git/usr/bin/openssl.exe'
python -m tls_workbench --output .runtime/latest
```

## What the lab measures

| Case | Expected observation |
| --- | --- |
| Classical baseline | Verified X25519 connection |
| Hybrid migration | Verified X25519MLKEM768 connection |
| Compatible fallback | Hybrid-capable client negotiates X25519 with classical server |
| No shared group | Handshake fails; not interpreted as universal lack of PQ support |
| Wrong hostname | Certificate verification fails |
| Classical rollback | Fresh connection succeeds with restored classical group |

A separate real-network test accepts TCP but stalls TLS, verifying a bounded timeout. Each case creates a new server and client. Rollback here means restarting the lab server with classical configuration, not hot reconfiguration of a production proxy.

## Evidence and limits

The Windows run in `reports/windows-lab/` records six successful expectations using OpenSSL 3.5.3 and Python 3.12.14. `reports/initial-parser-run.json` preserves the first failed run: classical output used `Peer Temp Key`, which the initial parser did not recognize. The subsequent parser fix was followed by a fresh full run. Failures are retained rather than rewritten as successes.

- Generated one-day RSA certificates are explicit laboratory credentials. Private keys remain in a temporary directory, are removed after the run, and are excluded from Git.
- Hybrid key agreement does **not** make RSA certificate authentication post-quantum.
- Timings include process startup and shutdown. They are **not handshake-only latency**, throughput measurements, or evidence of comparative performance.
- Verification uses an explicit lab trust anchor and hostname checks. A successful process without recognizable group/verification evidence is unknown.
- The CLI reports OpenSSL diagnostics. A separate [integration test](tests/test_wire.py) forwards one loopback connection at a time and reads the final ServerHello key share directly from TLS records. It compares the [IANA group ID](https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8) with the client result for classical, hybrid and fallback cases. It handles [HelloRetryRequest](https://www.rfc-editor.org/rfc/rfc8446#section-4.1.3) and reassembles fragmented hello messages. The test replays the same handshake bytes with split record boundaries in memory after the live connection closes. The test keeps traffic in memory and does not add packet evidence to saved reports.
- Only IPv4 loopback is supported. No remote scanning, private service credentials, or production mutation occurs.
- The Linux CI base image/package repositories can receive updates; each run prints the actual OpenSSL build. This is not a bit-for-bit locked toolchain.

## Architecture

`runner.py` contains a bounded subprocess probe, outcome classifier, temporary server lifecycle, six-case experiment, and static JSON/HTML reporting. Server output is redirected to disk to avoid pipe deadlocks; children are terminated and reaped on exit. Arguments are passed as a list, without shell interpolation. The OS assigns a candidate free port; startup checks detect a server that loses the port race.

## Industrial pilot acceptance gates

Before claiming deployment readiness: independently parse handshake captures; support an explicit allowlist of operator-owned staging endpoints; separate full handshakes from resumption; randomize repeated classical/hybrid measurements; test a real reverse proxy and legacy clients; test expired/untrusted chains; pin build inputs; review report redaction and resource limits. A partner-operated staging pilot and security review are required before any production claim.

## Standards and implementation

- [NIST FIPS 203: ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [OpenSSL s_client](https://docs.openssl.org/3.5/man1/openssl-s_client/)
- [OpenSSL s_server](https://docs.openssl.org/3.5/man1/openssl-s_server/)

No new cryptographic primitive is implemented here. Project tests validate operational behavior, not the mathematical security of ML-KEM.
