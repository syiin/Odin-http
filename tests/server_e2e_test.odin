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

EXPECTED_RESPONSE ::
	"HTTP/1.1 200 OK\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Content-Length: 13\r\n" +
	"Connection: close\r\n" +
	"\r\n" +
	"Hello, World!"

// Starts the server on a free port, stops it when the test ends, and returns the address it prints.
@(private)
start_server :: proc(t: ^testing.T) -> (address: string) {
	testing.set_fail_timeout(t, 15 * time.Second)

	env, env_err := os.environ(context.temp_allocator)
	if env_err != nil {
		testing.fail_now(t, "cannot read environment")
	}
	env_with_port := make([dynamic]string, context.temp_allocator)
	append(&env_with_port, ..env)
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
	testing.expect_value(t, response, EXPECTED_RESPONSE)
}

@(test)
request_head_split_across_writes_is_answered_once :: proc(t: ^testing.T) {
	address := start_server(t)

	response := send_request(t, address, "GET / HTTP/1.1\r\nHo", "st: localhost\r\n", "\r\n")
	testing.expect_value(t, response, EXPECTED_RESPONSE)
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
	testing.expect_value(t, response, EXPECTED_RESPONSE)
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
	testing.expect_value(t, response, EXPECTED_RESPONSE)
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
