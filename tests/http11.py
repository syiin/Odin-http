"""Black-box HTTP/1.1 checks for a clocked origin serving a stable Hello World at /.

Run `make conformance` or `python3 tests/http11.py PATH_TO_BINARY`.
Only the executable and its PORT=0 startup convention are shared with the server.
Exit 0: covered checks passed; 1: mismatch; 2: incomplete run or harness error.
"""

import argparse
import os
import re
import select
import socket
import subprocess
import sys
import threading
import time
from email.utils import formatdate, parsedate_to_datetime


# The representation is a fixture, not a requirement of HTTP.
BODY = b"Hello, World!"
TIMEOUT = 5


def exchange(port, request):
    # Read through EOF even for HEAD. HTTP clients often hide an illegal body.
    deadline = time.monotonic() + TIMEOUT
    with socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT) as sock:
        sock.sendall(request.encode("ascii"))
        wire = bytearray()
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("no EOF after Connection: close")
            sock.settimeout(remaining)
            chunk = sock.recv(8192)
            if not chunk:
                return bytes(wire)
            wire.extend(chunk)
            if len(wire) > 1024 * 1024:
                raise RuntimeError("response exceeds the oracle's 1 MiB limit")


def valid_date(value):
    try:
        date = parsedate_to_datetime(value.decode("ascii"))
        return date.tzinfo is not None and formatdate(date.timestamp(), usegmt=True).encode() == value
    except (ValueError, OverflowError, OSError):
        return False


def check(wire, method, expected, section):
    head, separator, body = wire.partition(b"\r\n\r\n")
    if not separator:
        yield f"9112 §2.1: no complete response head in {wire[:80]!r}"
        return
    line, *fields = head.split(b"\r\n")
    status = re.fullmatch(rb"HTTP/1\.1 ([1-5][0-9]{2}) [\t\x20-\x7e\x80-\xff]*", line)
    if not status:
        yield f"9112 §§2.3,4: expected HTTP/1.1 status line, got {line!r}"
        return
    code = int(status[1])
    if code < 200:
        raise RuntimeError("informational responses outside this profile")
    if code != expected:
        yield f"{section}: expected {expected}, got {code}"

    headers = {}
    for field in fields:
        match = re.fullmatch(rb"([!#$%&'*+.^_`|~0-9A-Za-z-]+):([\t\x20-\x7e\x80-\xff]*)", field)
        if not match:
            yield f"9112 §5: invalid field line {field!r}"
            continue
        headers.setdefault(match[1].lower(), []).append(match[2].strip(b" \t"))

    dates = headers.get(b"date", [])
    if 200 <= code < 500 and (len(dates) != 1 or not valid_date(dates[0])):
        yield f"9110 §§6.6.1,5.6.7: expected one IMF-fixdate Date, got {dates or 'none'}"

    lengths = headers.get(b"content-length", [])
    if lengths and b"transfer-encoding" in headers:
        yield "9112 §6.2: both Transfer-Encoding and Content-Length"
        return
    no_body = method == "HEAD" or code in (204, 304)
    if no_body and body:
        yield f"9112 §6.3: expected no body for {method} {code}, got {len(body)} bytes"
    if lengths:
        # HEAD and 304 can advertise the length of the corresponding GET.
        size = len(BODY) if no_body else len(body)
        if code == 204 or len(lengths) != 1 or not re.fullmatch(rb"0*" + str(size).encode(), lengths[0]):
            yield f"9110 §8.6: invalid Content-Length {lengths} for {code} (reference length {size})"
    if not no_body and b"transfer-encoding" in headers:
        raise RuntimeError("transfer-coded responses outside this profile")
    if method == "GET" and code == expected == 200 and body != BODY:
        yield f"fixture: expected {BODY!r}, got {body[:80]!r}"


def run(port):
    host = f"127.0.0.1:{port}"
    cases = [
        # name, request line prefix, fields, expected status, source
        ("GET", "GET /", [f"Host: {host}"], 200, "9110 §9.3.1 + fixture"),
        ("HEAD", "HEAD /", [f"Host: {host}"], 200, "9110 §9.3.2"),
        ("mixed-case Host", "GET /", [f"hOsT: {host}"], 200, "9110 §5.1"),
        ("absolute target", f"GET http://{host}/", [f"Host: {host}"], 200, "9112 §3.2.2"),
        ("missing Host", "GET /", [], 400, "9112 §3.2"),
        ("repeated Host", "GET /", [f"Host: {host}"] * 2, 400, "9112 §3.2"),
        ("invalid Host", "GET /", ["Host: two words"], 400, "9112 §3.2"),
        ("space before colon", "GET /", [f"Host: {host}", "Accept : */*"], 400, "9112 §5.1"),
        ("existing resource", "GET /", [f"Host: {host}", "If-Match: *"], 200, "9110 §13.1.1"),
        ("weak tag cannot match", "GET /", [f"Host: {host}", 'If-Match: W/"v1"'], 412, "9110 §§13.1.1,13.2.2"),
        ("conditional GET", "GET /", [f"Host: {host}", "If-None-Match: *"], 304, "9110 §13.1.2"),
        ("conditional HEAD", "HEAD /", [f"Host: {host}", "If-None-Match: *"], 304, "9110 §13.1.2"),
    ]
    failed = errors = 0
    for name, target, fields, expected, section in cases:
        request = "\r\n".join([target + " HTTP/1.1", *fields, "Connection: close", "", ""])
        try:
            wire = exchange(port, request)
            issues = list(check(wire, target.split()[0], expected, section))
        except (OSError, RuntimeError) as exc:
            errors += 1
            print(f"ERROR {name}: {exc}")
            continue
        failed += bool(issues)
        print(f"{'FAIL' if issues else 'PASS'}  {name} (RFC {section})")
        for issue in issues:
            print(f"      {issue}")
    print(f"{len(cases) - failed - errors} passed, {failed} failed, {errors} incomplete")
    return 2 if errors else int(bool(failed))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    args = parser.parse_args()
    with subprocess.Popen([args.binary], env={**os.environ, "PORT": "0"}, stdout=subprocess.PIPE) as server:
        try:
            deadline = time.monotonic() + TIMEOUT
            line = b""
            while b"\n" not in line and len(line) < 256:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or not select.select([server.stdout], [], [], remaining)[0]:
                    raise RuntimeError("server did not announce its port")
                part = os.read(server.stdout.fileno(), 256)
                if not part:
                    raise RuntimeError("server exited during startup")
                line += part
            line = line.split(b"\n", 1)[0]
            match = re.fullmatch(rb"Listening on http://127\.0\.0\.1:([0-9]+)", line)
            if not match or not 0 < int(match[1]) <= 65535:
                raise RuntimeError(f"unexpected server startup: {line!r}")

            # Keep draining logs so a full pipe cannot stall the server.
            def drain_stdout():
                while server.stdout.read(65536):
                    pass

            threading.Thread(target=drain_stdout, daemon=True).start()
            return run(int(match[1]))
        finally:
            server.terminate()
            try:
                server.wait(timeout=2)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
