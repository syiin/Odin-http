"""Black-box HTTP/1.1 checks for a clocked origin serving a stable Hello World at /.

Run `make conformance` or `python3 tests/http11.py PATH_TO_BINARY`.
Only the executable and its PORT=0 startup convention are shared with the server.
This profile uses one request per connection and an unencoded representation.
Range and OPTIONS support are optional. Read the observed status to distinguish
a partial response from a full one, or an unsupported method from a success.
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
from contextlib import contextmanager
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


def check(wire, method, expected, section, span=None, *, get_error_size=None):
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
    allowed = (expected,) if isinstance(expected, int) else expected
    if code not in allowed:
        yield f"{section}: expected {' or '.join(map(str, allowed))}, got {code}"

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
    if code == 405 and b"allow" not in headers:
        yield "9110 §15.5.6: 405 requires Allow"
    if code == 204 and b"transfer-encoding" in headers:
        yield "9112 §6.1: 204 forbids Transfer-Encoding"
    if lengths and b"transfer-encoding" in headers:
        yield "9112 §6.2: both Transfer-Encoding and Content-Length"
        return
    no_body = method == "HEAD" or code in (204, 304)
    if no_body and body:
        yield f"9112 §6.3: expected no body for {method} {code}, got {len(body)} bytes"
    if lengths:
        # HEAD and 304 can advertise the length of the corresponding GET.
        size = len(BODY) if no_body else len(body)
        if method == "HEAD" and code >= 400 and code in allowed:
            if get_error_size is None:
                raise RuntimeError("no valid matching GET error for HEAD Content-Length")
            size = get_error_size
        if code == 204 or len(lengths) != 1 or not re.fullmatch(rb"0*" + str(size).encode(), lengths[0]):
            yield f"9110 §8.6: invalid Content-Length {lengths} for {code} (reference length {size})"
    if not no_body and b"transfer-encoding" in headers:
        raise RuntimeError("transfer-coded responses outside this profile")
    if method == "GET" and code in (200, 206):
        for value in headers.get(b"content-encoding", []):
            if any(coding.strip().lower() != b"identity" for coding in value.split(b",")):
                yield f"fixture: expected unencoded content, got {value!r}"
    if method == "GET" and code == 200 and 200 in allowed and body != BODY:
        yield f"fixture: expected {BODY!r}, got {body[:80]!r}"

    ranges = headers.get(b"content-range", [])
    if code == 206 and span is not None:
        for value in headers.get(b"content-type", []):
            if value.partition(b";")[0].strip().lower() == b"multipart/byteranges":
                yield "9110 §15.3.7.2: multipart response to a single range"
        first, last = span
        pattern = rb"bytes 0*%d-0*%d/(?:0*%d|\*)" % (first, last, len(BODY))
        if len(ranges) != 1 or not re.fullmatch(pattern, ranges[0], re.I):
            yield f"9110 §§14.4,15.3.7.1: expected bytes {first}-{last}, got {ranges}"
        part = BODY[first:last + 1]
        if body != part:
            yield f"9110 §15.3.7.1: expected {part!r}, got {body[:80]!r}"
    if code == 416 and ranges:
        # Sending this field is recommended, but its value must be correct if sent.
        if len(ranges) != 1 or not re.fullmatch(rb"bytes \*/0*%d" % len(BODY), ranges[0], re.I):
            yield f"9110 §14.4: expected bytes */{len(BODY)}, got {ranges}"


def requests(port):
    host = f"127.0.0.1:{port}"
    authority = f"Host: {host}"
    options = (200, 204, 405, 501)
    cases = [
        # name, request line prefix, fields, allowed status, source, optional inclusive span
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
        ("empty absolute path", f"GET http://{host}", [authority], 200, "9110 §4.2.3"),
        ("Host whitespace", "GET /", [f"Host:\t{host} \t"], 200, "9112 §5.1"),
        ("absolute target without Host", f"GET http://{host}/", [], 400, "9112 §§3.2,3.2.2"),
        ("invalid date ignored", "GET /", [authority, "If-Modified-Since: yesterday"], 200, "9110 §13.1.3"),
        ("invalid cutoff ignored", "GET /", [authority, "If-Unmodified-Since: tomorrow"], 200, "9110 §13.1.4"),
        ("If-Match overrides date", "GET /", [authority, "If-Match: *",
            "If-Unmodified-Since: Thu, 01 Jan 1970 00:00:00 GMT"], 200, "9110 §13.1.4"),
        ("If-Match fails first", "GET /", [authority, "If-None-Match: *",
            'If-Match: W/"old"'], 412, "9110 §13.2.2"),
        ("If-Match passes then If-None-Match fails", "GET /", [authority,
            "If-Match: *", "If-None-Match: *"], 304, "9110 §13.2.2"),
        ("precondition before range", "GET /", [authority, "Range: bytes=1-3",
            "If-None-Match: *"], 304, "9110 §13.2.2"),
        ("HEAD ignores Range", "HEAD /", [authority, "Range: bytes=1-3"], 200, "9110 §14.2"),
        ("middle bytes", "GET /", [authority, "Range: bytes=3-7"], (200, 206), "9110 §14.1.2", (3, 7)),
        ("suffix", "GET /", [authority, "Range: bytes=-4"], (200, 206), "9110 §14.1.2", (9, 12)),
        ("open end", "GET /", [authority, "Range: bytes=7-"], (200, 206), "9110 §14.1.2", (7, 12)),
        ("clipped end", "GET /", [authority, "Range: bytes=12-99"], (200, 206), "9110 §14.1.2", (12, 12)),
        ("past end", "GET /", [authority, "Range: bytes=13-"], (200, 416), "9110 §15.5.17"),
        ("resource OPTIONS", "OPTIONS /", [authority], options, "9110 §§9.1,9.3.7"),
        ("server OPTIONS", "OPTIONS *", [authority], options, "9112 §3.2.4"),
        ("OPTIONS ignores conditions", "OPTIONS /", [authority, "If-None-Match: *"], options, "9110 §13.2.1"),
    ]
    cases.extend([
        # Routing and field syntax. Keep the target resource fixed.
        ("absolute HEAD", f"HEAD http://{host}/", [authority], 200, "9112 §3.2.2"),
        ("uppercase scheme", f"GET HTTP://{host}/", [authority], 200, "9110 §4.2.3"),
        ("Host without padding", "GET /", [f"Host:{host}"], 200, "9112 §5.1"),
        ("Host after Accept", "GET /", ["Accept: */*", authority], 200, "9110 §5.3"),
        ("HEAD missing Host", "HEAD /", [], 400, "9112 §3.2"),
        ("OPTIONS missing Host", "OPTIONS *", [], 400, "9112 §3.2"),
        ("unknown empty field", "GET /", [authority, "Example-Note:"], 200, "9110 §§5.1,5.5"),
        ("quoted field value", "GET /", [authority, 'Example-Note: "a,b:c"'], 200, "9110 §5.6.4"),
        ("product and comment", "GET /", [authority, "User-Agent: Demo/1 (client)"], 200, "9110 §10.1.5"),
        ("relative referer", "GET /", [authority, "Referer: /index"], 200, "9110 §10.1.3"),

        # Preconditions must work independently of spelling, list layout and order.
        ("HEAD existing resource", "HEAD /", [authority, "If-Match: *"], 200, "9110 §13.1.1"),
        ("mixed-case condition", "GET /", [authority, "iF-NoNe-MaTcH: *"], 304, "9110 §5.1"),
        ("wildcard without padding", "GET /", [authority, "If-None-Match:*"], 304, "9112 §5.1"),
        ("wildcard with tabs", "GET /", [authority, "If-None-Match:\t*\t"], 304, "9112 §5.1"),
        ("empty weak tag", "GET /", [authority, 'If-Match: W/""'], 412, "9110 §8.8.3.2"),
        ("weak tag containing comma", "GET /", [authority, 'If-Match: W/"a,b"'], 412, "9110 §8.8.3"),
        ("weak tag list", "GET /", [authority, 'If-Match: W/"a", W/"b"'], 412, "9110 §13.1.1"),
        ("split tag list", "GET /", [authority, 'If-Match: W/"a"', 'If-Match: W/"b"'], 412, "9110 §5.2"),
        ("empty list member", "GET /", [authority, 'If-Match: W/"a",,W/"b"'], 412, "9110 §5.6.1.2"),
        ("tag before modification date", "GET /", [authority, "If-Modified-Since: Thu, 01 Jan 1970 00:00:00 GMT",
            "If-None-Match: *"], 304, "9110 §13.1.3"),
        ("failed match before range", "GET /", [authority, "Range: bytes=0-1", 'If-Match: W/"v"'], 412, "9110 §13.2.2"),
        ("condition before past end", "GET /", [authority, "Range: bytes=13-", "If-None-Match: *"], 304, "9110 §13.2.2"),
        ("routing before condition", "GET /", ["If-None-Match: *"], 400, "9110 §13.2.1"),
        ("absolute conditional GET", f"GET http://{host}/", [authority, "If-None-Match: *"], 304, "9110 §13.1.2"),

        # Optional ranges: 200 must still carry the entire representation.
        ("zero suffix", "GET /", [authority, "Range: bytes=-0"], (200, 416), "9110 §14.1.2"),
        ("outside closed interval", "GET /", [authority, "Range: bytes=13-14"], (200, 416), "9110 §14.1.2"),
        ("unknown range unit", "GET /", [authority, "Range: example=1-2"], 200, "9110 §14.2"),
        ("HEAD past end", "HEAD /", [authority, "Range: bytes=13-"], 200, "9110 §14.2"),

        ("absolute OPTIONS", f"OPTIONS http://{host}/", [authority], options, "9112 §3.2.2"),
        ("OPTIONS Max-Forwards", "OPTIONS *", [authority, "Max-Forwards: 0"], options, "9110 §7.6.2"),
        ("OPTIONS ignores If-Match", "OPTIONS /", [authority, 'If-Match: W/"a"'], options, "9110 §13.2.1"),
        ("OPTIONS ignores Range", "OPTIONS /", [authority, "Range: bytes=1-3"], options, "9110 §14.2"),
    ])

    for name, spec, span in [
        ("first byte", "bytes=0-0", (0, 0)),
        ("last byte", "bytes=12-12", (12, 12)),
        ("whole interval", "bytes=0-12", (0, 12)),
        ("oversized suffix", "bytes=-20", (0, 12)),
        ("one-byte suffix", "bytes=-1", (12, 12)),
        ("leading zero offsets", "bytes=002-004", (2, 4)),
        ("mixed-case unit", "ByTeS=1-2", (1, 2)),
        ("end at length", "bytes=8-13", (8, 12)),
    ]:
        cases.append((name, "GET /", [authority, f"Range: {spec}"], (200, 206), "9110 §§14.1,14.1.2", span))

    # The fixture is plain text, UTF-8, with no content coding. A server may
    # disregard an unsatisfied preference instead of responding with 406.
    for name, fields, expected, section in [
        ("exact media type", ["Accept: text/plain"], 200, "12.5.1"),
        ("media wildcard", ["Accept: text/*"], 200, "12.4.3"),
        ("media parameter", ['Accept: text/plain; charset="utf-8"'], 200, "12.5.1"),
        ("media type casing", ["Accept: TEXT/PLAIN"], 200, "8.3.1"),
        ("weighted alternatives", ["Accept: text/html;q=0.2, text/plain;q=0.9"], 200, "12.4.2"),
        ("split media list", ["Accept: application/json", "Accept: text/plain"], 200, "5.2"),
        ("unavailable media type", ["Accept: application/json"], (200, 406), "12.1"),
        ("specific exclusion", ["Accept: */*, text/plain;q=0"], (200, 406), "12.5.1"),
        ("empty encoding preference", ["Accept-Encoding:"], 200, "12.5.3"),
        ("implicit identity", ["Accept-Encoding: gzip"], 200, "12.5.3"),
        ("specific identity preference", ["Accept-Encoding: *;q=0, identity"], 200, "12.5.3"),
        ("identity excluded", ["Accept-Encoding: identity;q=0, *;q=0"], (200, 406), "12.5.3"),
    ]:
        cases.append((name, "GET /", [authority, *fields], expected, f"9110 §{section}"))

    # Direct requests to the origin exercise compatibility, not cache storage.
    for directive, section in [("max-age=0", 1), ("max-stale", 2), ("min-fresh=60", 3),
                               ("no-cache", 4), ("no-store", 5), ("no-transform", 6)]:
        cases.append((directive, "GET /", [authority, f"Cache-Control: {directive}"], 200, f"9111 §5.2.1.{section}"))

    for name, target, fields, expected, section, *span in cases:
        request = "\r\n".join([target + " HTTP/1.1", *fields, "Connection: close", "", ""])
        yield (name, request, expected, section, *span)

    for name, fields, section in [
        ("mixed-case close", ["Connection: ClOsE"], "9110 §7.6.1"),
        ("lowercase connection field", ["connection: close"], "9110 §5.1"),
        ("close after extension", ["Connection: Example, close", "Example: test"], "9110 §7.6.1"),
        ("close before extension", ["Connection: close, Example"], "9112 §9.6"),
        ("split connection list", ["Connection: Example", "Connection: close"], "9110 §5.2"),
        ("trailer capability", ["Connection: TE, close", "TE: trailers"], "9110 §10.1.4"),
    ]:
        yield name, "\r\n".join(["GET / HTTP/1.1", authority, *fields, "", ""]), 200, section

    # OPTIONS permits request content. Its meaning is application-specific.
    for name, framing, payload, section in [
        ("zero length", "Content-Length: 0", "", "9112 §6.2"),
        ("fixed length", "Content-Length: 5", "hello", "9112 §6.3"),
        ("empty chunks", "Transfer-Encoding: chunked", "0\r\n\r\n", "9112 §7.1"),
        ("multiple chunks", "Transfer-Encoding: chunked", "2\r\nhe\r\n3\r\nllo\r\n0\r\n\r\n", "9112 §7.1"),
        ("hex chunk size", "Transfer-Encoding: chunked", "A\r\n0123456789\r\n0\r\n\r\n", "9112 §7.1"),
        ("chunk extension", "Transfer-Encoding: chunked", "5;note=test\r\nhello\r\n0\r\n\r\n", "9112 §7.1.1"),
    ]:
        request = "\r\n".join(["OPTIONS / HTTP/1.1", authority, "Content-Type: text/plain",
                                framing, "Connection: close", "", payload])
        yield name, request, (*options, 415), section


def run(port):
    failed = errors = 0
    # Pair error responses by target, fields and status. Run GET before HEAD.
    get_errors = {}
    cases = list(requests(port))
    for name, request, expected, section, *span in cases:
        try:
            wire = exchange(port, request)
            method, rest = request.split(" ", 1)
            issues = list(check(wire, method, expected, section, *span,
                                get_error_size=get_errors.get((rest, expected))))
            if not issues and method == "GET" and isinstance(expected, int) and expected >= 400:
                get_errors[rest, expected] = len(wire.partition(b"\r\n\r\n")[2])
        except (OSError, RuntimeError) as exc:
            errors += 1
            print(f"ERROR {name}: {exc}")
            continue
        failed += bool(issues)
        status_line = wire.split(b"\r\n", 1)[0][:80]
        print(f"{'FAIL' if issues else 'PASS'}  {name} (RFC {section}): {status_line!r}")
        for issue in issues:
            print(f"      {issue}")
    print(f"{len(cases) - failed - errors} passed, {failed} failed, {errors} incomplete")
    return 2 if errors else int(bool(failed))


@contextmanager
def start_server(binary, **settings):
    env = {**os.environ, "PORT": "0"}
    for name in ("TLS_CERT", "TLS_KEY", "HTTP_VERSION"):
        env.pop(name, None)
    env.update(settings)
    with subprocess.Popen([binary], env=env, stdout=subprocess.PIPE) as server:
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
            scheme = b"https" if "TLS_CERT" in settings else b"http"
            match = re.fullmatch(rb"Listening on " + scheme + rb"://127\.0\.0\.1:([0-9]+)", line)
            if not match or not 0 < int(match[1]) <= 65535:
                raise RuntimeError(f"unexpected server startup: {line!r}")

            # Keep draining logs so a full pipe cannot stall the server.
            def drain_stdout():
                while server.stdout.read(65536):
                    pass

            threading.Thread(target=drain_stdout, daemon=True).start()
            yield int(match[1])
        finally:
            server.terminate()
            try:
                server.wait(timeout=2)
            except subprocess.TimeoutExpired:
                server.kill()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary")
    args = parser.parse_args()
    try:
        with start_server(args.binary) as port:
            sys.exit(run(port))
    except (OSError, RuntimeError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        sys.exit(2)
