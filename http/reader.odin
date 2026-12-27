#+private
package http

import "core:strings"
import "core:time"

MAX_REQUEST_HEAD :: 8192
REQUEST_TIMEOUT :: 5 * time.Second

Reader :: struct {
	client:     ^Connection,
	buf:        [MAX_REQUEST_HEAD]byte,
	first, end: int,
}

fill :: proc(r: ^Reader) -> int {
	n := receive(r.client, r.buf[r.end:])
	if n < 0 { return 408 }
	if n == 0 { return BAD_REQUEST }
	r.end += n
	return 0
}

// The returned bytes are valid only until the next read. Keep any bytes
// following CRLF for the next line or body, even across a buffer refill.
read_line :: proc(r: ^Reader, limit, too_long: int) -> (string, int) {
	scanned := 0
	for {
		data := string(r.buf[r.first:r.end])
		if i := strings.index_byte(data[scanned:], '\n'); i >= 0 {
			n := scanned + i + 1
			if n > limit { return "", too_long }
			if n < 2 || data[n - 2] != '\r' { return "", BAD_REQUEST }
			r.first += n
			return data[:n - 2], 0
		}
		scanned = len(data)
		if scanned >= limit { return "", too_long }
		if r.first > 0 {
			copy(r.buf[:], r.buf[r.first:r.end])
			r.first, r.end = 0, scanned
		}
		if err := fill(r); err != 0 { return "", err }
	}
}

read_bytes :: proc(r: ^Reader, body: ^[dynamic]byte, count: int) -> int {
	if count > MAX_BODY - len(body^) { return TOO_LARGE }
	left := count
	for left > 0 {
		if r.first == r.end {
			r.first, r.end = 0, 0
			if err := fill(r); err != 0 { return err }
		}
		n := min(left, r.end - r.first)
		append(body, ..r.buf[r.first:r.first + n])
		r.first += n
		left -= n
	}
	return 0
}
