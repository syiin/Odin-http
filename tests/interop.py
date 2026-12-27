# /// script
# requires-python = ">=3.11"
# dependencies = ["curl-cffi==0.17.1", "hypercorn[h3]==0.18.0", "aioquic==1.10.0", "h11>=0.16,<1", "h2>=4.2,<5"]
# ///
"""Run `uv run tests/interop.py` after building. Requires openssl on PATH.

These are project capability checks, including optional RFC features. The
100 baseline cases in http11.py remain independent of these dependencies.
"""

import asyncio
import http.client
import os
import re
import select
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing

import h11
from aioquic.asyncio import QuicConnectionProtocol, connect
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from curl_cffi import CurlHttpVersion, CurlOpt, requests
from h2.connection import H2Connection
from h2.events import DataReceived as H2Data, ResponseReceived, StreamEnded
from hypercorn.asyncio import serve
from hypercorn.config import Config

from http11 import BODY, TIMEOUT, start_server


BINARY = "./build/odin-http"
HOST = "127.0.0.1"
DATA = b"abc\x00\xff\r\nend"


class Server(unittest.TestCase):
    def setUp(self):
        self.port = self.enterContext(start_server(BINARY))
        self.conn = http.client.HTTPConnection(HOST, self.port, timeout=TIMEOUT)
        self.addCleanup(self.conn.close)

    def request(self, method="GET", path="/", status=200, expected=BODY, **kwargs):
        self.conn.request(method, path, **kwargs)
        response = self.conn.getresponse()
        with response:
            self.assertEqual(response.version, 11)
            self.assertEqual(response.status, status)
            self.assertEqual(response.read(), expected)
            return response.headers

    def test_keep_alive(self):
        # RFC 9112 §9.3. http.client reconnects automatically, so check identity.
        self.conn.connect()
        original = self.conn.sock
        self.request("HEAD", expected=b"")
        self.assertIs(self.conn.sock, original)
        self.request("POST", "/echo", body=DATA, expected=DATA)
        self.assertIs(self.conn.sock, original)
        self.request(headers={"Connection": "close"})
        self.assertIsNone(self.conn.sock)

    def test_concurrent_requests(self):
        with socket.create_connection((HOST, self.port), timeout=TIMEOUT) as first:
            first.sendall(f"GET / HTTP/1.1\r\nHost: {HOST}:{self.port}\r\n".encode())
            self.conn.timeout = 2
            self.request()
            first.sendall(b"Connection: close\r\n\r\n")
            with http.client.HTTPResponse(first) as response:
                response.begin()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), BODY)

    def test_chunked_request(self):
        self.request("POST", "/echo", body=iter([DATA[:4], DATA[4:]]),
                     encode_chunked=True, expected=DATA)

    def test_chunked_response(self):
        headers = self.request(path="/chunked")
        self.assertEqual(headers.get("Transfer-Encoding", "").lower(), "chunked")
        self.assertNotIn("Content-Length", headers)

    def test_continue(self):
        with socket.create_connection((HOST, self.port), timeout=TIMEOUT) as sock:
            sock.sendall((f"POST /echo HTTP/1.1\r\nHost: {HOST}:{self.port}\r\n"
                          f"Expect: 100-continue\r\nContent-Length: {len(DATA)}\r\n\r\n").encode())
            with sock.makefile("rb") as reader:
                self.assertEqual(reader.readline(1024).split()[:2], [b"HTTP/1.1", b"100"])
                http.client.parse_headers(reader)
            sock.sendall(DATA)
            with http.client.HTTPResponse(sock) as response:
                response.begin()
                self.assertEqual(response.status, 200)
                self.assertEqual(response.read(), DATA)

    def test_range_validator(self):
        # RFC 9110 §§13.1.5, 14.4. Discover the validator from the origin.
        tag = self.request()["ETag"]
        self.assertRegex(tag or "", r'^"[^" ]*"$')
        partial = self.request(headers={"Range": "bytes=2-5", "If-Range": tag},
                               status=206, expected=BODY[2:6])
        self.assertEqual(partial["Content-Range"], "bytes 2-5/13")
        self.request(headers={"Range": "bytes=2-5", "If-Range": '"stale-' + tag[1:]})

    def test_zero_suffix(self):
        # RFC 9110 §14.1.2: a zero suffix selects no bytes, even in a list.
        self.conn.request("GET", "/", headers={"Range": "bytes=-00"})
        with self.conn.getresponse() as response:
            response.read()
            self.assertEqual(response.status, 416)
        headers = self.request(headers={"Range": "bytes=0-1,-0"}, status=206, expected=BODY[:2])
        self.assertEqual(headers["Content-Range"], "bytes 0-1/13")

    def test_etag(self):
        tag = self.request()["ETag"]
        self.assertIsNotNone(tag)
        cached = self.request(headers={"If-None-Match": "W/" + tag}, status=304, expected=b"")
        self.assertEqual(cached["ETag"], tag)
        self.request(headers={"If-Match": tag})

    def test_modified_since(self):
        date = self.request()["Last-Modified"]
        self.assertIsNotNone(date)
        self.request(headers={"If-Modified-Since": date}, status=304, expected=b"")
        self.request(headers={"If-Unmodified-Since": date})


def client(url, method, data, **settings):
    env = {**os.environ, "NO_PROXY": "*", "no_proxy": "*"}
    for key in ("CA_FILE", "HTTP_VERSION", "SSL_CERT_FILE", "CURL_CA_BUNDLE"):
        env.pop(key, None)
    return subprocess.run([BINARY, "client", method, url], input=data, capture_output=True,
                          timeout=TIMEOUT, env={**env, **settings})


class Client(unittest.TestCase):
    def exchange(self, response, method="GET", data=b""):
        # h11 parses the request. Send exact response bytes, including trailers.
        with socket.create_server((HOST, 0)) as listener:
            listener.settimeout(TIMEOUT)
            authority = f"{HOST}:{listener.getsockname()[1]}"
            url = f"http://{authority}/one%20two?q=x%2Fy#fragment"
            with ThreadPoolExecutor(1) as pool:
                result = pool.submit(client, url, method, data)
                with closing(listener.accept()[0]) as sock:
                    sock.settimeout(TIMEOUT)
                    peer = h11.Connection(h11.SERVER)
                    body = bytearray()
                    while True:
                        event = peer.next_event()
                        if event is h11.NEED_DATA:
                            peer.receive_data(sock.recv(8192))
                        elif isinstance(event, h11.Request):
                            self.assertEqual(event.http_version, b"1.1")
                            self.assertEqual(event.method, method.encode())
                            self.assertEqual(event.target, b"/one%20two?q=x%2Fy")
                            self.assertEqual(dict(event.headers)[b"host"], authority.encode())
                            if peer.they_are_waiting_for_100_continue:
                                sock.sendall(b"HTTP/1.1 100 Continue\r\n\r\n")
                        elif isinstance(event, h11.Data):
                            body.extend(event.data)
                        else:
                            self.assertIsInstance(event, h11.EndOfMessage)
                            break
                    self.assertEqual(body, data)
                    sock.sendall(response)
                return result.result()

    def test_post(self):
        result = self.exchange(b"HTTP/1.1 201 Created\r\nContent-Length: 3\r\n\r\na\x00b", "POST", DATA)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stderr, rb"\b201\b")
        self.assertEqual(result.stdout, b"a\x00b")

    def test_head(self):
        result = self.exchange(b"HTTP/1.1 200 OK\r\nContent-Length: 123\r\n\r\n", "HEAD")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, b"")

    def test_chunked(self):
        result = self.exchange(b"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 200 OK\r\n"
                               b"Transfer-Encoding: chunked\r\nTrailer: Example\r\n\r\n"
                               b"2;a=b\r\nhi\r\n3\r\n!\x00?\r\n0\r\nExample: done\r\n\r\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stderr, rb"\b200\b")
        self.assertEqual(result.stdout, b"hi!\x00?")

    def test_close_delimited(self):
        result = self.exchange(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n" + DATA)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, DATA)

    def test_incomplete(self):
        # RFC 9112 §8: a partial message is not a successful transfer.
        for wire in (b"Content-Length: 4\r\n\r\nabc", b"Transfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n"):
            with self.subTest(wire=wire):
                result = self.exchange(b"HTTP/1.1 200 OK\r\n" + wire)
                self.assertGreater(result.returncode, 0, result.stderr)


async def report_protocol(scope, receive, send):
    if scope["type"] == "lifespan":
        await receive()
        await send({"type": "lifespan.startup.complete"})
        await receive()
        await send({"type": "lifespan.shutdown.complete"})
        return
    body = bytearray()
    while True:
        event = await receive()
        if event["type"] == "http.disconnect":
            return
        body.extend(event["body"])
        if not event.get("more_body"):
            break
    prefix = f'{scope["http_version"]} {scope["method"]} {scope["path"]}\n'.encode()
    await send({"type": "http.response.start", "status": 200, "headers": []})
    await send({"type": "http.response.body", "body": prefix + body})


class UploadPeer(QuicConnectionProtocol):
    def __init__(self, quic, **kwargs):
        super().__init__(quic, **kwargs)
        self.http = H3Connection(quic)
        self.events = asyncio.Queue()

    def quic_event_received(self, event):
        for message in self.http.handle_event(event):
            self.events.put_nowait(message)


class TLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = cls.enterClassContext(tempfile.TemporaryDirectory())
        cls.cert = directory + "/cert.pem"
        cls.key = directory + "/key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                        "-subj", "/CN=loopback", "-addext", f"subjectAltName=IP:{HOST}",
                        "-keyout", cls.key, "-out", cls.cert], check=True, stderr=subprocess.PIPE)

    def test_http2_early_response(self):
        # RFC 9113 §8.1: rejecting one upload must not interrupt the other.
        ctx = ssl.create_default_context(cafile=self.cert)
        ctx.set_alpn_protocols(["h2"])
        with start_server(BINARY, TLS_CERT=self.cert, TLS_KEY=self.key) as port, \
                socket.create_connection((HOST, port), timeout=TIMEOUT) as sock, \
                ctx.wrap_socket(sock, server_hostname=HOST) as tls:
            self.assertEqual(tls.selected_alpn_protocol(), "h2")
            peer = H2Connection()
            peer.initiate_connection()
            headers = [(":method", "POST"), (":scheme", "https"),
                       (":authority", f"{HOST}:{port}"), (":path", "/echo")]
            peer.send_headers(1, headers + [("expect", "unsupported")])
            peer.send_headers(3, headers + [("trailer", "example")])
            peer.send_data(1, b"in flight", end_stream=True)
            peer.send_data(3, DATA)
            peer.send_headers(3, [("example", "done")], end_stream=True)
            tls.sendall(peer.data_to_send())
            statuses, ended, body = {}, set(), bytearray()
            while ended != {1, 3}:
                data = tls.recv(16384)
                self.assertTrue(data, f"closed after streams {ended}")
                for event in peer.receive_data(data):
                    if isinstance(event, ResponseReceived):
                        statuses[event.stream_id] = dict(event.headers)[b":status"]
                    elif isinstance(event, H2Data) and event.stream_id == 3:
                        body.extend(event.data)
                    elif isinstance(event, StreamEnded):
                        ended.add(event.stream_id)
            self.assertEqual(statuses, {1: b"417", 3: b"200"})
            self.assertEqual(body, DATA)

    def test_http3_continue(self):
        with start_server(BINARY, TLS_CERT=self.cert, TLS_KEY=self.key) as port:
            asyncio.run(asyncio.wait_for(self.upload(port), TIMEOUT))

    async def upload(self, port):
        config = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN, cafile=self.cert)
        async with connect(HOST, port, configuration=config, create_protocol=UploadPeer) as peer:
            # The first client-initiated bidirectional QUIC stream has ID 0.
            peer.http.send_headers(0, [(b":method", b"POST"), (b":scheme", b"https"),
                                       (b":authority", f"{HOST}:{port}".encode()), (b":path", b"/echo"),
                                       (b"expect", b"100-continue"), (b"content-length", str(len(DATA)).encode())])
            peer.transmit()
            interim = await peer.events.get()
            self.assertIsInstance(interim, HeadersReceived)
            self.assertEqual(dict(interim.headers)[b":status"], b"100")
            peer.http.send_data(0, DATA, end_stream=True)
            peer.transmit()
            event = await peer.events.get()
            self.assertIsInstance(event, HeadersReceived)
            self.assertEqual(dict(event.headers)[b":status"], b"200")
            body = bytearray()
            while not event.stream_ended:
                event = await peer.events.get()
                self.assertIsInstance(event, DataReceived)
                body.extend(event.data)
            self.assertEqual(body, DATA)

    def test_server(self):
        for version, requested, negotiated in [
            ("1.1", CurlHttpVersion.V1_1, CurlHttpVersion.V1_1),
            ("2", CurlHttpVersion.V2TLS, CurlHttpVersion.V2_0),
            ("3", CurlHttpVersion.V3ONLY, CurlHttpVersion.V3),
        ]:
            with self.subTest(version=version), start_server(
                BINARY, TLS_CERT=self.cert, TLS_KEY=self.key, HTTP_VERSION=version
            ) as port, requests.Session(curl_options={CurlOpt.PROXY: b""}) as session:
                response = session.post(f"https://{HOST}:{port}/echo", data=DATA, verify=self.cert,
                                        http_version=requested, timeout=TIMEOUT, allow_redirects=False)
                self.assertEqual(response.http_version, negotiated)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.content, DATA)

    def test_client(self):
        # Bind TCP and QUIC independently on ephemeral ports. Check the version
        # observed by the peer, not what the client says it requested.
        server = self.enterContext(subprocess.Popen(
            [sys.executable, __file__, "--peer", self.cert, self.key], stderr=subprocess.PIPE, bufsize=0))
        self.addCleanup(server.kill)
        ports = {}
        deadline = time.monotonic() + TIMEOUT
        while len(ports) < 2:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([server.stderr], [], [], remaining)[0]:
                self.fail("Hypercorn did not start both listeners")
            line = server.stderr.readline()
            self.assertTrue(line, "Hypercorn exited before startup")
            match = re.search(rb"Running on https://127\.0\.0\.1:(\d+) ", line)
            if match:
                ports["udp" if b"(QUIC)" in line else "tcp"] = int(match[1])
        for version in ("1.1", "2", "3"):
            port = ports["udp" if version == "3" else "tcp"]
            url = f"https://{HOST}:{port}/peer"
            with self.subTest(version=version, trust="local"):
                result = client(url, "POST", DATA, HTTP_VERSION=version, CA_FILE=self.cert)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f"{version} POST /peer\n".encode() + DATA)
            with self.subTest(version=version, trust="system"):
                result = client(url, "POST", DATA, HTTP_VERSION=version)
                self.assertGreater(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, b"")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--peer"]:
        config = Config()
        config.certfile, config.keyfile = sys.argv[2:]
        config.bind = config.quic_bind = [f"{HOST}:0"]
        asyncio.run(serve(report_protocol, config))
    else:
        unittest.main(verbosity=2)
