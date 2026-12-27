#+private
package http

import "core:fmt"
import "core:strings"

write_head :: proc(conn: ^Connection, line: string, fields: []Header, finish := false) -> bool {
	b := strings.builder_make(context.temp_allocator)
	fmt.sbprintf(&b, "%s\r\n", line)
	for f in fields { fmt.sbprintf(&b, "%s: %s\r\n", f.name, f.value) }
	if finish { strings.write_string(&b, "Connection: close\r\n") }
	strings.write_string(&b, "\r\n")
	return write_all(conn, bytes(strings.to_string(b)))
}

reply1 :: proc(conn: ^Connection, res: Response, finish: bool) -> bool {
	reason := ""
	switch res.status {
	case 200:
		reason = "OK"
	case 204:
		reason = "No Content"
	case 206:
		reason = "Partial Content"
	case 304:
		reason = "Not Modified"
	case 400:
		reason = "Bad Request"
	case 405:
		reason = "Method Not Allowed"
	case 408:
		reason = "Request Timeout"
	case 412:
		reason = "Precondition Failed"
	case 413:
		reason = "Content Too Large"
	case 414:
		reason = "URI Too Long"
	case 416:
		reason = "Range Not Satisfiable"
	case 417:
		reason = "Expectation Failed"
	case 431:
		reason = "Request Header Fields Too Large"
	case 500:
		reason = "Internal Server Error"
	case 501:
		reason = "Not Implemented"
	case 505:
		reason = "HTTP Version Not Supported"
	}
	if !write_head(
		conn,
		fmt.tprintf("HTTP/1.1 %d %s", res.status, reason),
		res.headers,
		finish,
	) { return false }
	if !res.chunked { return write_all(conn, res.body) }
	if len(res.body) > 0 &&
	   (!write_all(conn, bytes(fmt.tprintf("%x\r\n", len(res.body)))) ||
			   !write_all(conn, res.body) ||
			   !write_all(conn, bytes("\r\n"))) { return false }
	return write_all(conn, bytes("0\r\n\r\n"))
}

http1 :: proc(conn: ^Connection, req: Request, out: ^Response) -> bool {
	target := req.method == "CONNECT" ? header(req.headers, "Host") : req.target
	if !write_head(conn, fmt.tprintf("%s %s HTTP/1.1", req.method, target), req.headers) ||
	   !write_all(conn, req.body) { return false }
	r := Reader {
		client = conn,
	}
	for _ in 0 ..< 16 {
		line, failure := read_line(&r, MAX_REQUEST_HEAD, 400)
		if failure != 0 ||
		   len(line) < 12 ||
		   (line[:9] != "HTTP/1.1 " && line[:9] != "HTTP/1.0 ") ||
		   len(line) > 12 && line[12] != ' ' { return false }
		conn.closing = line[7] == '0'
		status, err := size(line[9:12], 10)
		if err != 0 || status < 100 || status == 101 || status > 599 { return false }
		fields := make([dynamic]Header, context.temp_allocator)
		length, chunked := -1, false
		remaining := 1 << 20
		for {
			field, problem := read_line(&r, min(remaining, MAX_REQUEST_HEAD), 400)
			if problem != 0 { return false }
			if field == "" { break }
			remaining -= len(field) + 2
			name, value, ok := parse_field(strings.clone(field, context.temp_allocator))
			if !ok { return false }
			append(&fields, Header{name, value})
			switch {
			case strings.equal_fold(name, "Connection"):
				for s in strings.split_iterator(&value, ",") { if strings.equal_fold(strings.trim(s, OWS), "close") { conn.closing = true } }
			case strings.equal_fold(name, "Content-Length"):
				for part in strings.split_iterator(&value, ",") {
					n, e := size(strings.trim(part, OWS), 10)
					if e != 0 || length >= 0 && n != length || chunked { return false }
					length = n
				}
				if length < 0 { return false }
			case strings.equal_fold(name, "Transfer-Encoding"):
				if chunked || length >= 0 || !strings.equal_fold(value, "chunked") { return false }
				chunked = true
			}
		}
		if status < 200 { continue }
		body: [dynamic]byte
		defer delete(body)
		if req.method != "HEAD" && status != 204 && status != 304 {
			switch {
			case chunked:
				if read_chunks(&r, &body) != 0 { return false }
			case length >= 0:
				if read_bytes(&r, &body, length) != 0 { return false }
			case:
				conn.closing = true
				append(&body, ..r.buf[r.first:r.end])
				for {
					n := receive(conn, r.buf[:])
					if n < 0 || len(body) + n > MAX_BODY { return false }
					if n == 0 { break }
					append(&body, ..r.buf[:n])
				}
			}
		}
		if r.first != r.end { conn.closing = true }
		out.chunked = b64(chunked)
		save(out, status, fields[:], body[:])
		return true
	}
	return false
}
