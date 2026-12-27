# Odin HTTP

`make build` produces one executable, `build/odin-http`. It runs the Hello World server by default. The `client` subcommand sends one request. Import `http` to use the same client and server in another Odin program.

## Build and test

Target: Debian 12 or 13, Linux x86-64, glibc. Run `.agents/setup` to install Odin `dev-2026-12` and missing packages. On Debian 12 it builds OpenSSL 3.5.10 under `$HOME/.local/share/odin-http` without replacing the system libraries. The resulting binaries use that local library path. For a manual build, install that compiler, Clang, Make, pkg-config, `libssl-dev` (OpenSSL 3.5 or newer with QUIC), `libnghttp2-dev` and `libnghttp3-dev`. Set `PATH` to include `$HOME/.local/bin` if necessary.

```sh
make build
make test         # Odin unit and socket tests, including local TLS; needs curl and openssl
make conformance  # the 100 HTTP/1.1 cases; needs Python 3
make interop      # independent client/server checks for HTTP/1.1, 2 and 3; needs uv and openssl
```

Odin owns both HTTP endpoints, including message parsing, framing, stream state, HTTP/2 flow control, HTTP/3 control streams, header encoding, routing, ranges, validators and connection reuse. The binary links directly to these external primitives:

- Linux and glibc provide sockets, polling, threads, DNS, signal handling and HTTP date conversion.
- OpenSSL `libssl` and `libcrypto` provide TLS, certificate verification and QUIC connections and streams, including retransmission, transport flow control and encryption.
- `libnghttp2` decodes HPACK. `libnghttp3` decodes QPACK and manages the decoder's buffers. No HTTP sessions or frame APIs from either library are used. Inspect `nm -D build/odin-http | grep nghttp` to see the imports.

The executable starts no helpers. The tests use separate peers and a disposable certificate.

## Run the demo

Run `make run` in one terminal. It listens on IPv4 loopback, port 8080. Set `PORT=0` to allocate a port and read the first line, `Listening on http://127.0.0.1:<port>`. In another terminal:

```sh
./build/odin-http client GET http://127.0.0.1:8080/
printf 'a\000b' | ./build/odin-http client POST http://127.0.0.1:8080/echo | od -An -tx1
curl -i --raw http://127.0.0.1:8080/chunked
curl -i -H 'Range: bytes=3-7' http://127.0.0.1:8080/
```

`GET` and `HEAD` select `Hello, World!` on any path. The representation has a stable ETag and Last-Modified date. It supports byte ranges, including multipart ranges, `If-Range`, `If-Match`, `If-None-Match`, `If-Modified-Since` and `If-Unmodified-Since`. `GET /chunked` uses HTTP/1.1 chunk framing for the full response. HTTP/2 and HTTP/3 use their native frames. `POST /echo` returns the exact bytes sent. `OPTIONS` advertises the allowed methods.

`client METHOD URL` reads stdin for POST only. It writes the decoded message body to stdout without a newline. It prints the protocol and numeric status to stderr. HTTP error responses are results; transport, certificate and I/O failures exit nonzero. The client does not follow redirects or request automatic compression.

## Use HTTPS, HTTP/2 and HTTP/3

For a disposable local certificate, run these commands in the repository root:

```sh
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
  -subj /CN=localhost -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' \
  -keyout build/key.pem -out build/cert.pem
PORT=8443 TLS_CERT=build/cert.pem TLS_KEY=build/key.pem ./build/odin-http
```

The server announces `https://` and listens on the same port for TCP (HTTP/1.1 and HTTP/2 negotiated by TLS) and UDP (HTTP/3). Both sockets must be available. No server version flag is needed. Without certificates, the server accepts cleartext HTTP/1 only.

```sh
CA_FILE=build/cert.pem HTTP_VERSION=2 ./build/odin-http client GET https://127.0.0.1:8443/
printf 'hello' | CA_FILE=build/cert.pem HTTP_VERSION=3 ./build/odin-http client POST https://127.0.0.1:8443/echo
```

The client verifies the certificate chain and hostname. `CA_FILE` replaces the system roots with a PEM bundle. `HTTP_VERSION=1.1`, `2` or `3` forces that client protocol. The default uses HTTP/1 for cleartext and negotiates HTTP/2 or HTTP/1.1 for HTTPS. HTTP/3 requires explicit selection and HTTPS.

## Use the Odin package

After `make build`, a sibling directory such as `example/` can import `../http`. A handler returns the status, application headers and binary body. The transport sets framing and suppresses the body for HEAD. Set `representation = true` on a 200 response to opt into range and conditional processing. Supply validators as response headers. Set `chunked = true` for chunked HTTP/1.1 output.

```odin
package main

import "core:fmt"
import "../http"

mirror :: proc(req: http.Request) -> http.Response {
    return {status = 200, body = req.body}
}

main :: proc() {
    err := http.serve({address = "127.0.0.1:8081", handler = mirror})
    fmt.eprintln(err)
}
```

`serve` blocks. Handlers run concurrently. Keep shared data immutable or synchronize it. The request and its slices are borrowed. Return static data, request slices, or data allocated with `context.temp_allocator`, which lasts through response serialization. Do not return slices into a handler's local arrays or retain request slices after the call.

```odin
fetch :: proc(url: string) {
    client, err := http.open()
    if err != "" { fmt.eprintln(err); return }
    defer http.close(client)
    res, failure := http.send(client, {method = "GET", target = url})
    if failure != "" { fmt.eprintln(failure); return }
    defer http.release(&res)
    fmt.println(res.status, http.header(res.headers, "Content-Type"), len(res.body))
}
```

`open` accepts a CA file and a version (`.Auto`, `.HTTP1`, `.HTTP2`, `.HTTP3`). Send absolute URLs. Release each successful response once and close the client once after all sends finish. A client keeps one idle connection for sequential reuse. Concurrent calls can dial separate connections. Use the same long-lived allocator for the client across calls.

## Limits

The API buffers bodies. The server accepts requests up to 16 MiB. The client limits both directions to 16 MiB. The server admits 256 connections and runs one worker per connection. It uses a five-second I/O deadline, renewed between requests. The client uses a 20-second I/O deadline. System DNS lookup can block separately.

HTTP/1 has an 8192-byte request head limit. HTTP/1.1 persists by default and processes pipelined requests in order. HTTP/1.0, parse failures and `Connection: close` end the connection.

HTTP/2 and HTTP/3 accept up to 32 concurrent request streams per connection and 64 KiB of decoded fields per stream. The worker interleaves incoming streams but calls handlers serially on that connection. A slow handler or a blocked QUIC write can delay other streams. The encoders send literals. QPACK advertises zero dynamic capacity. There is no server push, cleartext HTTP/2, tunnel, upgrade or 0-RTT API. Some protocol violations end the connection rather than sending a detailed stream error. This is a buffered origin and client, not a complete HTTP/2 or HTTP/3 conformance implementation.
