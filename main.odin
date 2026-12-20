package main

import "core:bytes"
import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:time"

DEFAULT_PORT :: 8080
MAX_REQUEST_HEAD :: 8192
// A client that sends nothing must not hold up the single-threaded server forever.
REQUEST_HEAD_TIMEOUT :: 5 * time.Second

HELLO_RESPONSE ::
	"HTTP/1.1 200 OK\r\n" +
	"Content-Type: text/plain; charset=utf-8\r\n" +
	"Content-Length: 13\r\n" +
	"Connection: close\r\n" +
	"\r\n" +
	"Hello, World!"

main :: proc() {
	port := DEFAULT_PORT
	if value, found := os.lookup_env("PORT", context.temp_allocator); found {
		parsed, ok := strconv.parse_int(value, 10)
		if !ok || parsed < 0 || parsed > 65535 {
			fmt.eprintfln("invalid PORT: %q", value)
			os.exit(1)
		}
		port = parsed
	}

	listener, listen_err := net.listen_tcp({net.IP4_Loopback, port})
	if listen_err != nil {
		fmt.eprintln("listen failed:", listen_err)
		os.exit(1)
	}
	endpoint, _ := net.bound_endpoint(listener)
	fmt.printfln("Listening on http://%s", net.endpoint_to_string(endpoint, context.temp_allocator))

	for {
		client, _, accept_err := net.accept_tcp(listener)
		if accept_err != nil {
			continue
		}
		handle_client(client)
	}
}

// Reads the request head, then answers every request with Hello World and closes.
handle_client :: proc(client: net.TCP_Socket) {
	defer net.close(client)
	if net.set_option(client, .Receive_Timeout, REQUEST_HEAD_TIMEOUT) != nil {
		return
	}

	buf: [MAX_REQUEST_HEAD]byte
	n := 0
	for !request_head_complete(buf[:n]) {
		if n == len(buf) {
			return
		}
		read, err := net.recv_tcp(client, buf[n:])
		if err != nil || read == 0 {
			return
		}
		n += read
	}
	net.send_tcp(client, transmute([]byte)string(HELLO_RESPONSE))
}

// The request head ends at the first empty line (RFC 9112, section 2.1).
request_head_complete :: proc(data: []byte) -> bool {
	return bytes.contains(data, transmute([]byte)string("\r\n\r\n"))
}
