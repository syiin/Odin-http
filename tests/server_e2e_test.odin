#+test
package tests

import "core:fmt"
import "core:net"
import "core:os"
import "core:strings"
import "core:testing"
import "core:time"

// Runs the binary built by `make build`; use `make test-e2e`.
BINARY :: "build/odin-http"

expect_hello :: proc(t: ^testing.T, response: string) {
	status, _, rest := strings.partition(response, "\r\nDate: ")
	testing.expect_value(t, status, "HTTP/1.1 200 OK")
	date, _, content := strings.partition(rest, "\r\n")
	testing.expect_value(t, len(date), 29)
	testing.expect(t, strings.has_suffix(date, " GMT"))
	testing.expect_value(t, content,
		"Content-Type: text/plain; charset=utf-8\r\n" +
		"Content-Length: 13\r\n" +
		"Connection: close\r\n" +
		"\r\n" +
		"Hello, World!")
}

// Starts the server on a free port, stops it when the test ends, and returns the address it prints.
@(private)
start_server :: proc(t: ^testing.T) -> (address: string) {
	testing.set_fail_timeout(t, 15 * time.Second)

	env, env_err := os.environ(context.temp_allocator)
	if env_err != nil {
		testing.fail_now(t, "cannot read environment")
	}
	env_with_port := make([dynamic]string, context.temp_allocator)
	for entry in env {
		if !strings.has_prefix(entry, "PORT=") {
			append(&env_with_port, entry)
		}
	}
	append(&env_with_port, "PORT=0")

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

	PREFIX :: "Listening on http://"
	first_line := strings.trim_space(string(line[:]))
	if !strings.has_prefix(first_line, PREFIX) {
		testing.fail_now(t, fmt.tprintf("unexpected first line: %q", first_line))
	}
	return first_line[len(PREFIX):]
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

	response := send_request(t, address, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
	expect_hello(t, response)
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
