#+test
package tests

import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:testing"
import "core:time"
import "../http"

// Runs the binary built by `make build`; use `make test-e2e`.
BINARY :: "build/odin-http"

expect_hello :: proc(t: ^testing.T, response: string) {
	head, _, body := strings.partition(response, "\r\n\r\n")
	testing.expect(t, strings.has_prefix(head, "HTTP/1.1 200 OK\r\n"))
	_, _, rest := strings.partition(head, "\r\nDate: ")
	date, _, _ := strings.partition(rest, "\r\n")
	testing.expect_value(t, len(date), 29)
	testing.expect(t, strings.has_suffix(date, " GMT"))
	testing.expect(t, strings.contains(response, "\r\nContent-Length: 13\r\n"))
	testing.expect(t, strings.contains(response, "\r\nContent-Type: text/plain; charset=utf-8\r\n"))
	testing.expect_value(t, body, "Hello, World!")
}

// Starts the server on a free port, stops it when the test ends, and returns the address it prints.
@(private)
start_server :: proc(t: ^testing.T, cert := "", key := "") -> (address: string) {
	testing.set_fail_timeout(t, 15 * time.Second)

	env, env_err := os.environ(context.temp_allocator)
	if env_err != nil {
		testing.fail_now(t, "cannot read environment")
	}
	env_with_port := make([dynamic]string, context.temp_allocator)
	for entry in env {
		if !strings.has_prefix(entry, "PORT=") && !strings.has_prefix(entry, "TLS_CERT=") && !strings.has_prefix(entry, "TLS_KEY=") {
			append(&env_with_port, entry)
		}
	}
	append(&env_with_port, "PORT=0")
	if cert != "" {
		append(&env_with_port, fmt.tprintf("TLS_CERT=%s", cert), fmt.tprintf("TLS_KEY=%s", key))
	}

	stdout_r, stdout_w, pipe_err := os.pipe()
	if pipe_err != nil {
		testing.fail_now(t, "cannot create pipe")
	}
	defer os.close(stdout_r)

	process, start_err := os.process_start({command = {BINARY}, env = env_with_port[:], stdout = stdout_w})
	os.close(stdout_w)
	if start_err != nil {
		testing.fail_now(t, fmt.tprintf("cannot start %s: %v", BINARY, start_err))
	}
	process_ptr := new_clone(process)
	testing.cleanup(t, proc(data: rawptr) {
		process := (^os.Process)(data)
		_ = os.process_kill(process^)
		_, _ = os.process_wait(process^)
		free(process)
	}, process_ptr)

	line := make([dynamic]byte, context.temp_allocator)
	buf: [256]byte
	for !strings.contains(string(line[:]), "\n") {
		n, read_err := os.read(stdout_r, buf[:])
		if read_err != nil || n == 0 {
			testing.fail_now(t, "server exited before printing its address")
		}
		append(&line, ..buf[:n])
	}

	prefix := cert == "" ? "Listening on http://" : "Listening on https://"
	first_line := strings.trim_space(string(line[:]))
	if !strings.has_prefix(first_line, prefix) {
		testing.fail_now(t, fmt.tprintf("unexpected first line: %q", first_line))
	}
	return first_line[len(prefix):]
}

// Sends each part in its own write, pausing between them, and returns everything read until the server closes.
@(private)
send_request :: proc(t: ^testing.T, address: string, parts: ..string) -> (response: string) {
	socket, dial_err := net.dial_tcp(address)
	if dial_err != nil {
		testing.fail_now(t, fmt.tprintf("cannot connect: %v", dial_err))
	}
	defer net.close(socket)

	for part, i in parts {
		if i > 0 {
			time.sleep(50 * time.Millisecond)
		}
		if _, send_err := net.send_tcp(socket, transmute([]byte)part); send_err != nil {
			testing.fail_now(t, fmt.tprintf("cannot send: %v", send_err))
		}
	}
	net.shutdown(socket, .Send)

	received := make([dynamic]byte, context.temp_allocator)
	buf: [1024]byte
	for {
		n, recv_err := net.recv_tcp(socket, buf[:])
		if recv_err != nil {
			testing.fail_now(t, fmt.tprintf("cannot receive: %v", recv_err))
		}
		if n == 0 {
			break
		}
		append(&received, ..buf[:n])
	}
	return string(received[:])
}

@(test)
get_returns_hello_world :: proc(t: ^testing.T) {
	address := start_server(t)

	response := send_request(t, address, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	expect_hello(t, response)
}

@(test)
request_head_split_across_writes_is_answered_once :: proc(t: ^testing.T) {
	address := start_server(t)

	response := send_request(t, address, "GET / HTTP/1.1\r\nHo", "st: localhost\r\n", "\r\n")
	expect_hello(t, response)
}

@(test)
server_survives_client_that_hangs_up_mid_request :: proc(t: ^testing.T) {
	address := start_server(t)

	socket, dial_err := net.dial_tcp(address)
	if dial_err != nil {
		testing.fail_now(t, fmt.tprintf("cannot connect: %v", dial_err))
	}
	net.send_tcp(socket, transmute([]byte)string("GET / HTTP/1.1\r\nHost: loc"))
	net.close(socket)

	response := send_request(t, address, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	expect_hello(t, response)
}

@(test)
idle_client_does_not_block_other_clients :: proc(t: ^testing.T) {
	address := start_server(t)

	idle, dial_err := net.dial_tcp(address)
	if dial_err != nil {
		testing.fail_now(t, fmt.tprintf("cannot connect: %v", dial_err))
	}
	defer net.close(idle)

	start := time.tick_now()
	response := send_request(t, address, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	expect_hello(t, response)
	testing.expect(t, time.tick_since(start) < 2*time.Second)
}

@(test)
request_syntax_and_semantics :: proc(t: ^testing.T) {
	address := start_server(t)
	cases := []struct{request, status: string}{
		{"GET / HTTP/1.1", "400"},
		{"GET / HTTP/1.1\r\nHost: a\r\nhOSt: a", "400"},
		{"GET / HTTP/1.1\r\nHost: [::1]:bad", "400"},
		{"GET / HTTP/1.1\r\nHost: a\r\nBad : x", "400"},
		{"GET / HTTP/1.1\r\nHost: a\r\n folded", "400"},
		{"GET / HTTP/1.1\r\nHost: a\r\nX: a\x00b", "400"},
		{"GET /%zz HTTP/1.1\r\nHost: a", "400"},
		{"GET * HTTP/1.1\r\nHost: a", "400"},
		{"GET / HTTP/1.0", "200"},
		{"GET / HTTP/1.2\r\nHost: a", "200"},
		{"GET / HTTP/2.0\r\nHost: a", "505"},
		{"GET / HTTP/1.1\r\nHost: a\r\nIf-None-Match: *", "304"},
		{"GET / HTTP/1.1\r\nHost: a\r\nIf-Match: \"other\"", "412"},
		{"get / HTTP/1.1\r\nHost: a", "501"},
		{"POST / HTTP/1.1\r\nHost: a", "405"},
		{"CONNECT a:443 HTTP/1.1\r\nHost: a", "405"},
		{"OPTIONS * HTTP/1.1\r\nHost: a", "204"},
		{"HEAD / HTTP/1.1\r\nHost: a", "200"},
	}
	for tc in cases {
		response := send_request(t, address, fmt.tprintf("%s\r\n\r\n", tc.request))
		testing.expectf(t, strings.has_prefix(response, fmt.tprintf("HTTP/1.1 %s ", tc.status)), "%q: %q", tc.request, response)
		if tc.status == "204" || tc.status == "405" {
			testing.expect(t, strings.contains(response, "\r\nAllow: GET, HEAD, OPTIONS\r\n"))
		}
		if tc.status == "204" { testing.expect(t, !strings.contains(response, "Content-Length:")) }
		if tc.status != "200" || strings.has_prefix(tc.request, "HEAD ") {
			_, separator, body := strings.partition(response, "\r\n\r\n")
			testing.expect(t, separator != "" && body == "")
		}
	}
}

@(test)
body_framing :: proc(t: ^testing.T) {
	address := start_server(t)
	GET :: "\r\nGET http://example.org/a%20b?q HTTP/1.1\r\nhOsT:\t[::1]:80\r\n"
	CHUNKED :: "Transfer-Encoding: chunked\r\n\r\n"
	expect_hello(t, send_request(t, address, GET + "Content-Length: 03, 3\r\n\r\na", "bc"))
	expect_hello(t, send_request(t, address, GET + CHUNKED + "3;x=\"a;b\"\r", "\na\x00b\r\n0\r\nX: end\r\n", "\r\n"))
	invalid_bodies := []string{
		"Content-Length: 1, 2\r\n\r\n", "Content-Length: +1\r\n\r\n",
		"Content-Length: 0\r\n" + CHUNKED, "Transfer-Encoding: chunked, gzip\r\n\r\n",
		"Transfer-Encoding: chunked, chunked\r\n\r\n", CHUNKED + "g\r\n",
		CHUNKED + "1\r\nab\r\n0\r\n\r\n", CHUNKED + "0\r\nBad : x\r\n\r\n",
	}
	for invalid in invalid_bodies {
		response := send_request(t, address, fmt.tprintf("%s%s", GET, invalid))
		testing.expectf(t, strings.has_prefix(response, "HTTP/1.1 400 "), "%q: %q", invalid, response)
	}
}

@(test)
oversized_requests_return_complete_errors :: proc(t: ^testing.T) {
	address := start_server(t)
	large := strings.repeat("x", 9000, context.temp_allocator)
	uri := send_request(t, address, fmt.tprintf("GET /%s HTTP/1.1\r\nHost: x\r\n\r\n", large))
	field := send_request(t, address, fmt.tprintf("GET / HTTP/1.1\r\nHost: x\r\nX: %s\r\n\r\n", large))
	testing.expect(t, strings.has_prefix(uri, "HTTP/1.1 414 ") && strings.has_suffix(uri, "\r\n\r\n"))
	testing.expect(t, strings.has_prefix(field, "HTTP/1.1 431 ") && strings.has_suffix(field, "\r\n\r\n"))
}

@(test)
pipeline_preserves_binary_body_and_stops_at_close :: proc(t: ^testing.T) {
	address := start_server(t)
	response := send_request(t, address,
		"POST /echo HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n" +
		"2\r\na\x00\r\n1\r\n\xff\r\n0\r\nX-End: yes\r\n\r\n" +
		"GET /chunked HTTP/1.1\r\nHost: x\r\nConnection: keep-alive, Close\r\n\r\n" +
		"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
	first, _, rest := strings.partition(response, "\r\n\r\n")
	testing.expect(t, strings.contains(first, "Content-Length: 3"))
	testing.expect(t, !strings.contains(first, "Connection: close"))
	second, _, body := strings.partition(rest, "\r\n\r\n")
	testing.expect(t, strings.has_prefix(second, "a\x00\xffHTTP/1.1 200 OK\r\n"))
	testing.expect(t, strings.contains(second, "Transfer-Encoding: chunked"))
	testing.expect(t, strings.contains(second, "Connection: close"))
	testing.expect(t, !strings.contains(second, "Content-Length:"))
	testing.expect_value(t, body, "d\r\nHello, World!\r\n0\r\n\r\n")
}

@(test)
client_ranges_and_validators :: proc(t: ^testing.T) {
	url := fmt.tprintf("http://%s/", start_server(t))
	client, err := http.open()
	if err != "" { testing.fail_now(t, err) }
	defer http.close(client)
	chunked, chunk_err := http.send(client, {method = "GET", target = fmt.tprintf("%schunked#local", url)})
	if chunk_err != "" { testing.fail_now(t, chunk_err) }
	defer http.release(&chunked)
	testing.expect(t, bool(chunked.chunked))
	testing.expect_value(t, string(chunked.body), "Hello, World!")
	first, failure := http.send(client, {method = "HEAD", target = url})
	if failure != "" { testing.fail_now(t, failure) }
	defer http.release(&first)
	testing.expect_value(t, len(first.body), 0)
	testing.expect_value(t, http.header(first.headers, "content-length"), "13")
	etag := http.header(first.headers, "ETag")
	modified := http.header(first.headers, "Last-Modified")
	testing.expect(t, etag != "" && modified != "")
	cases := []struct{name, value: string, status: int, content: string}{
		{"If-Range", etag, 206, "lo, W"},
		{"If-Range", `"other"`, 200, "Hello, World!"},
		{"If-None-Match", fmt.tprintf("W/%s", etag), 304, ""},
		{"If-Modified-Since", modified, 304, ""},
		{"If-Unmodified-Since", "Thu, 01 Jan 1970 00:00:00 GMT", 412, ""},
	}
	for tc in cases {
		fields := []http.Header{{"Range", "bytes=3-7"}, {tc.name, tc.value}}
		res, problem := http.send(client, {method = "GET", target = url, headers = fields})
		if problem != "" { testing.fail_now(t, problem) }
		defer http.release(&res)
		testing.expect_value(t, res.status, tc.status)
		testing.expect_value(t, string(res.body), tc.content)
	}
}

@(test)
verified_tls_and_binary_echo :: proc(t: ^testing.T) {
	dir, dir_err := os.make_directory_temp("", "odin-http-*", context.temp_allocator)
	if dir_err != nil { testing.fail_now(t, "cannot make certificate directory") }
	defer os.remove_all(dir)
	cert := fmt.tprintf("%s/cert.pem", dir)
	key := fmt.tprintf("%s/key.pem", dir)
	state, _, stderr, err := os.process_exec({command = {"openssl", "req", "-x509", "-newkey", "ec",
		"-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes", "-days", "1", "-subj", "/CN=localhost",
		"-addext", "subjectAltName=IP:127.0.0.1", "-out", cert, "-keyout", key}}, context.temp_allocator)
	if err != nil || state.exit_code != 0 { testing.fail_now(t, fmt.tprintf("openssl: %s", stderr)) }
	url := fmt.tprintf("https://%s/echo", start_server(t, cert, key))
	untrusted, open_err := http.open()
	if open_err != "" { testing.fail_now(t, open_err) }
	defer http.close(untrusted)
	bad, verify_err := http.send(untrusted, {method = "GET", target = url})
	defer http.release(&bad)
	testing.expect(t, verify_err != "")
	versions := []http.Version{.HTTP1, .HTTP2, .HTTP3}
	// Cross the initial HTTP/2 flow-control window and the one-byte QUIC length.
	data := make([]byte, 131073, context.temp_allocator)
	for &b, i in data { b = byte(i*31) }
	for version in versions {
		client, problem := http.open(cert, version)
		if problem != "" { testing.fail_now(t, problem) }
		defer http.close(client)
		if version == .HTTP2 {
			// The server rejects the request before granting credit for the whole
			// upload. The next send must still be able to use the same client.
			rejected, rejection_err := http.send(client, {
				method = "POST", target = url, body = data, headers = {{"Expect", "unsupported"}},
			})
			if rejection_err != "" { testing.fail_now(t, rejection_err) }
			defer http.release(&rejected)
			testing.expect_value(t, rejected.status, 417)
		}
		fields := []http.Header{{"Expect", "100-continue"}, {"Content-Type", "application/octet-stream"}, {"X-Request", "binary"}}
		res, failure := http.send(client, {method = "POST", target = url, headers = fields, body = data})
		if failure != "" { testing.fail_now(t, failure) }
		defer http.release(&res)
		testing.expect_value(t, res.version, version)
		testing.expect_value(t, res.status, 200)
		testing.expect(t, string(res.body) == string(data))

		partial, partial_err := http.send(client, {method = "GET", target = url, headers = {{"Range", "bytes=0-1,-00,10-12"}}})
		if partial_err != "" { testing.fail_now(t, partial_err) }
		defer http.release(&partial)
		testing.expect_value(t, partial.status, 206)
		testing.expect(t, strings.has_prefix(http.header(partial.headers, "content-type"), "multipart/byteranges; boundary="))
		testing.expect(t, strings.contains(string(partial.body), "bytes 0-1/13\r\n\r\nHe\r\n"))
		testing.expect(t, strings.contains(string(partial.body), "bytes 10-12/13\r\n\r\nld!\r\n"))
		testing.expect(t, !strings.contains(string(partial.body), "13-12/13"))

		head, head_err := http.send(client, {method = "HEAD", target = url})
		if head_err != "" { testing.fail_now(t, head_err) }
		defer http.release(&head)
		testing.expect_value(t, len(head.body), 0)
		testing.expect_value(t, http.header(head.headers, "content-length"), "13")
		testing.expect(t, string(res.body) == string(data))
	}
}

@(test)
curl_gets_hello_world_over_http_1_1 :: proc(t: ^testing.T) {
	address := start_server(t)

	url := fmt.tprintf("http://%s/", address)
	state, stdout, stderr, err := os.process_exec(
		{command = {"curl", "--noproxy", "*", "--silent", "--show-error", "--http1.1", "--write-out", "\n%{http_code} %{http_version}", url}},
		context.temp_allocator,
	)
	if err != nil {
		testing.fail_now(t, fmt.tprintf("cannot run curl: %v", err))
	}
	testing.expectf(t, state.exit_code == 0, "curl failed: %s", stderr)
	testing.expect_value(t, string(stdout), "Hello, World!\n200 1.1")
}
