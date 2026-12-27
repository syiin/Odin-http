package main

import "core:fmt"
import "core:net"
import "core:os"
import "core:strconv"
import "core:strings"
import "core:time"

DEFAULT_PORT :: 8080
MAX_REQUEST_HEAD :: 8192
// A client that sends nothing must not hold up the single-threaded server forever.
REQUEST_TIMEOUT :: 5 * time.Second

HELLO :: "Hello, World!"
ALLOW :: "Allow: GET, HEAD, OPTIONS\r\n"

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

handle_client :: proc(client: net.TCP_Socket) {
	defer net.close(client)
	defer free_all(context.temp_allocator)

	r := Reader{client = client, start = time.tick_now()}
	request: Request
	status := read_head(&r, &request)
	if status == "" {
		if request.expect_continue && !request.http10 && (request.chunked || request.length > 0) {
			if _, err := net.send_tcp(client, transmute([]byte)string("HTTP/1.1 100 Continue\r\n\r\n")); err != nil {
				return
			}
		}
		if request.chunked {
			status = read_chunks(&r)
		} else {
			status = discard(&r, request.length)
		}
	}
	if status == "" {
		status = request.options ? "204 No Content" : "200 OK"
	}
	response := make_response(status, request.head, time.now())
	if _, err := net.send_tcp(client, transmute([]byte)response); err != nil { return }

	// RFC 9112 section 9.6: let the client read the response before closing
	// with unread input. Bound the drain so the next client can make progress.
	if net.shutdown(client, .Send) != nil { return }
	drain_start := time.tick_now()
	if net.set_option(client, .Receive_Timeout, 10 * time.Millisecond) != nil { return }
	for time.tick_since(drain_start) < 10 * time.Millisecond {
		if n, err := net.recv_tcp(client, r.buf[:]); err != nil || n == 0 { break }
	}
}

make_response :: proc(status: string, head: bool, now: time.Time) -> string {
	year, month, day := time.date(now)
	h, m, s := time.clock(now)
	date := fmt.tprintf("%s, %02d %s %04d %02d:%02d:%02d GMT",
		fmt.tprint(time.weekday(now))[:3], day, fmt.tprint(month)[:3], year, h, m, s)
	fields, body := "Content-Length: 0\r\n", ""
	switch status {
	case "200 OK":
		fields = fmt.tprintf("Content-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\n", len(HELLO))
		if !head { body = HELLO }
	case "204 No Content": fields = ALLOW
	case "304 Not Modified": fields = ""
	case "405 Method Not Allowed": fields = ALLOW + "Content-Length: 0\r\n"
	}
	return fmt.tprintf("HTTP/1.1 %s\r\nDate: %s\r\n%sConnection: close\r\n\r\n%s", status, date, fields, body)
}

Reader :: struct {
	client: net.TCP_Socket,
	start: time.Tick,
	buf: [MAX_REQUEST_HEAD]byte,
	first, end: int,
}

fill :: proc(r: ^Reader) -> string {
	remaining := REQUEST_TIMEOUT - time.tick_since(r.start)
	if remaining < time.Microsecond || net.set_option(r.client, .Receive_Timeout, remaining) != nil {
		return "408 Request Timeout"
	}
	n, err := net.recv_tcp(r.client, r.buf[r.end:])
	if err == .Timeout || err == .Would_Block { return "408 Request Timeout" }
	if err != nil || n == 0 { return BAD_REQUEST }
	r.end += n
	return ""
}

// The returned bytes are valid only until the next read. Keep any bytes
// following CRLF for the next line or body, even across a buffer refill.
read_line :: proc(r: ^Reader, limit: int, too_long: string) -> (string, string) {
	scanned := 0
	for {
		data := string(r.buf[r.first:r.end])
		if i := strings.index_byte(data[scanned:], '\n'); i >= 0 {
			n := scanned + i + 1
			if n > limit { return "", too_long }
			if n < 2 || data[n-2] != '\r' { return "", BAD_REQUEST }
			r.first += n
			return data[:n-2], ""
		}
		scanned = len(data)
		if scanned >= limit { return "", too_long }
		if r.first > 0 {
			copy(r.buf[:], r.buf[r.first:r.end])
			r.first, r.end = 0, scanned
		}
		if err := fill(r); err != "" { return "", err }
	}
}

discard :: proc(r: ^Reader, count: int) -> string {
	left := count
	for left > 0 {
		if r.first == r.end {
			r.first, r.end = 0, 0
			if err := fill(r); err != "" { return err }
		}
		n := min(left, r.end-r.first)
		r.first += n
		left -= n
	}
	return ""
}
