"""Bounded OpenSSL probes and an isolated, real-network migration lab."""

import argparse
import hashlib
import html
import json
import os
import platform
import re
import socket
import subprocess
import tempfile
import time
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

HYBRID = "X25519MLKEM768"


def command(binary, args, *, timeout=10, data=""):
    return subprocess.run(
        [binary, *args], input=data, capture_output=True, text=True,
        timeout=timeout, env={**os.environ, "LC_ALL": "C"},
    )


def classify(raw, returncode):
    group = re.search(r"(?:Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key):\s*([^,\r\n]+)", raw)
    group = group.group(1).strip() if group else None
    verified = "Verification: OK" in raw
    if returncode != 0:
        status = "verification_failed" if "certificate verify failed" in raw else "connection_failed"
    elif not verified or not group:
        status = "unknown"
    else:
        status = {HYBRID: "hybrid_observed", "X25519": "classical_observed"}.get(group, "unknown")
    return {"status": status, "negotiated_group": group, "certificate_verified": verified}


def probe(binary, port, groups, ca, hostname="localhost", timeout=5):
    args = ["s_client", "-connect", f"127.0.0.1:{port}", "-servername", hostname,
            "-verify_hostname", hostname, "-verify_return_error", "-CAfile", str(ca),
            "-tls1_3", "-groups", groups, "-brief", "-no_ticket"]
    start = time.perf_counter()
    try:
        result = command(binary, args, timeout=timeout)
        raw = result.stdout + result.stderr
        outcome = classify(raw, result.returncode)
        outcome["returncode"] = result.returncode
    except subprocess.TimeoutExpired:
        raw = "Probe deadline exceeded; subprocess terminated."
        outcome = {"status": "timeout", "negotiated_group": None, "certificate_verified": False}
    outcome.update(raw=raw, raw_sha256=hashlib.sha256(raw.encode()).hexdigest(),
                   process_elapsed_ms=round((time.perf_counter() - start) * 1000, 3),
                   offered_groups=groups, verified_hostname=hostname)
    return outcome


@contextmanager
def server(binary, directory, groups):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    # Bind loopback only; readiness also checks process survival to detect port races.
    with (directory / "server.log").open("w") as log:
        process = subprocess.Popen(
            [binary, "s_server", "-accept", f"127.0.0.1:{port}", "-cert", str(directory / "cert.pem"),
             "-key", str(directory / "key.pem"), "-tls1_3", "-groups", groups, "-www", "-no_ticket"],
            stdout=log, stderr=log, stdin=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 8
            while True:
                if process.poll() is not None:
                    raise RuntimeError("TLS server exited before readiness")
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=.2):
                        break
                except OSError:
                    if time.monotonic() >= deadline:
                        raise TimeoutError("TLS server not ready")
                    time.sleep(.05)
            yield port
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)


def run_lab(binary):
    version = command(binary, ["version"]).stdout.strip()
    available = command(binary, ["list", "-tls1_3", "-tls-groups"])
    if available.returncode or HYBRID not in available.stdout:
        raise RuntimeError("OpenSSL with X25519MLKEM768 support is required (3.5+)")
    rows = []
    with tempfile.TemporaryDirectory(prefix="tls-workbench-") as temporary:
        directory = Path(temporary)
        generated = command(binary, ["req", "-x509", "-newkey", "rsa:2048", "-noenc",
                            "-keyout", str(directory / "key.pem"), "-out", str(directory / "cert.pem"),
                            "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=DNS:localhost"])
        if generated.returncode:
            raise RuntimeError("Failed to generate ephemeral laboratory certificate")
        cert_hash = hashlib.sha256((directory / "cert.pem").read_bytes()).hexdigest()
        cases = [
            ("classical_baseline", "X25519", "X25519", "localhost", "classical_observed"),
            ("hybrid_migration", HYBRID, HYBRID, "localhost", "hybrid_observed"),
            ("classical_fallback", "X25519", HYBRID + ":X25519", "localhost", "classical_observed"),
            ("no_shared_group", "X25519", HYBRID, "localhost", "connection_failed"),
            ("wrong_hostname", HYBRID, HYBRID, "wrong.invalid", "verification_failed"),
            ("classical_rollback", "X25519", "X25519", "localhost", "classical_observed"),
        ]
        for name, supported, offered, hostname, expected in cases:
            with server(binary, directory, supported) as port:
                row = probe(binary, port, offered, directory / "cert.pem", hostname)
            row.update(case=name, server_groups=supported, expected=expected, passed=row["status"] == expected)
            rows.append(row)
    return {"schema_version": 1, "environment": "controlled loopback laboratory",
            "run_utc": datetime.now(timezone.utc).isoformat(), "openssl": version,
            "platform": platform.platform(), "python": platform.python_version(),
            "certificate_sha256": cert_hash, "authentication": "classical RSA laboratory certificate",
            "timing_scope": "subprocess wall time, NOT isolated handshake latency or a benchmark",
            "cases": rows, "passed": all(row["passed"] for row in rows)}


def save(report, output):
    output.mkdir(parents=True, exist_ok=True)
    (output / "report.json").write_text(json.dumps(report, indent=2, allow_nan=False) + "\n", encoding="utf-8")
    rows = "".join("<tr>" + "".join(f"<td>{html.escape(str(row[key]))}</td>" for key in
                    ("case", "status", "negotiated_group", "passed")) + "</tr>" for row in report["cases"])
    page = ('<!doctype html><meta charset="utf-8"><title>TLS migration evidence</title>'
            '<style>body{font:16px system-ui;max-width:1000px;margin:40px auto}td,th{padding:12px;border:1px solid #ccc}table{border-collapse:collapse}</style>'
            '<h1>TLS migration evidence</h1><p>Real loopback connections. Laboratory certificate; no production deployment claim.</p>'
            f'<p>{html.escape(report["openssl"])}</p><table><tr><th>Case</th><th>Observed</th><th>Group</th><th>Pass</th></tr>{rows}</table>'
            '<p>Hybrid key agreement does not imply post-quantum authentication. Raw evidence: report.json.</p>')
    (output / "report.html").write_text(page, encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--openssl", default=os.environ.get("OPENSSL_BIN", "openssl"))
    parser.add_argument("--output", type=Path, default=Path(".runtime/latest"))
    args = parser.parse_args()
    try:
        report = run_lab(args.openssl)
        save(report, args.output)
    except (OSError, RuntimeError, subprocess.SubprocessError) as error:
        parser.exit(2, f"Lab failed: {error}\n")
    print(json.dumps({"passed": report["passed"], "cases": len(report["cases"]), "output": str(args.output.resolve())}))
    raise SystemExit(0 if report["passed"] else 1)
