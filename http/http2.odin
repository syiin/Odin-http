#+private
package http

import "core:mem"

PREFACE :: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"

exact :: proc(conn: ^Connection, buf: []byte) -> bool {
	for pos := 0; pos < len(buf); {
		n := receive(conn, buf[pos:])
		if n <= 0 { return false }
		pos += n
	}
	return true
}

big :: proc(data: []byte) -> int {
	n := 0
	for b in data { n = n << 8 | int(b) }
	return n
}

frame2 :: proc(conn: ^Connection, kind, flags: byte, id: int, body: []byte) -> bool {
	n := len(body)
	head := [9]byte {
		byte(n >> 16),
		byte(n >> 8),
		byte(n),
		kind,
		flags,
		byte(id >> 24),
		byte(id >> 16),
		byte(id >> 8),
		byte(id),
	}
	return write_all(conn, head[:]) && write_all(conn, body)
}

headers2 :: proc(conn: ^Connection, s: ^Stream, req: Request, res: Response) -> bool {
	context.temp_allocator = mem.dynamic_arena_allocator(&s.arena)
	b := block(false, req, res)
	s.output = res.status == 0 ? req.body : res.body
	flags := byte(len(s.output) == 0 && res.status != 100)
	kind := byte(1)
	for len(b) > 0 {
		n := min(len(b), 16384)
		if n == len(b) { flags |= 4 }
		if !frame2(conn, kind, flags, s.id, b[:n]) { return false }
		kind, flags, b = 9, 0, b[n:]
	}
	return true
}

// One owner per connection maintains HPACK order and both levels of flow
// control. A stream waiting for credit does not stop frame processing.
http2 :: proc(conn: ^Connection, req: Request, out: ^Response) -> bool {
	client := out != nil
	first := conn.inflater == nil
	if first {
		if nghttp2_hd_inflate_new(&conn.inflater) != 0 { return false }
		conn.window, conn.initial = 65535, 65535
		settings := []byte{0, 3, 0, 0, 0, 32}
		if client {
			if !write_all(conn, bytes(PREFACE)) { return false }
			settings = []byte{0, 2, 0, 0, 0, 0}
		} else {
			buf: [len(PREFACE)]byte
			if !exact(conn, buf[:]) || string(buf[:]) != PREFACE { return false }
		}
		if !frame2(conn, 4, 0, 0, settings) { return false }
	}
	streams: map[int]^Stream
	defer {
		for _, s in streams { drop_stream(s) }
		delete(streams)
	}
	if client {
		conn.last_id = conn.last_id == 0 ? 1 : conn.last_id + 2
		s := new_stream(conn.last_id, conn.initial)
		streams[s.id] = s
		if !headers2(conn, s, req, {}) { return false }
	}
	head: [9]byte
	buf: [16384]byte
	continuation := 0
	end_headers_stream := false
	for {
		finished: [32]int
		count := 0
		for id, s in streams {
			for len(s.output) > 0 && min(conn.window, s.window) > 0 {
				n := min(16384, conn.window, s.window, len(s.output))
				if !frame2(conn, 0, byte(n == len(s.output)), id, s.output[:n]) { return false }
				s.output = s.output[n:]
				s.window -= n
				conn.window -= n
			}
			if s.replied && len(s.output) == 0 { finished[count] = id; count += 1 }
		}
		for id in finished[:count] { drop_stream(streams[id]); delete_key(&streams, id) }
		if !exact(conn, head[:]) { return false }
		n, kind, flags, id := big(head[:3]), head[3], head[4], big(head[5:]) & 0x7fffffff
		if n > len(buf) || !exact(conn, buf[:n]) { return false }
		if first && (kind != 4 || flags & 1 != 0) { return false }
		first = false
		if continuation != 0 && (kind != 9 || id != continuation) { return false }
		data := buf[:n]
		s := streams[id]
		switch kind {
		case 4:
			// SETTINGS
			if id != 0 || n % 6 != 0 { return false }
			if flags & 1 != 0 { if n != 0 { return false }; continue }
			for i := 0; i < n; i += 6 {
				key, value := big(data[i:i + 2]), big(data[i + 2:i + 6])
				if key == 4 {
					if value > 0x7fffffff { return false }
					for _, st in streams { st.window += value - conn.initial }
					conn.initial = value
				}
				if key == 5 && (value < 16384 || value > 0xffffff) { return false }
			}
			if !frame2(conn, 4, 1, 0, nil) { return false }
		case 5:
			// PUSH_PROMISE is disabled by the client preface.
			return false
		case 6:
			// PING
			if id != 0 || n != 8 || flags & 1 == 0 && !frame2(conn, 6, 1, 0, data) { return false }
		case 7:
			conn.closing = true
			if !client || n < 8 || big(data[:4]) < conn.last_id { return false }
		case 8:
			// WINDOW_UPDATE
			if n != 4 { return false }
			inc := big(data) & 0x7fffffff
			if inc == 0 { return false }
			if id ==
			   0 { conn.window += inc; if conn.window > 0x7fffffff { return false } } else if s != nil { s.window += inc; if s.window > 0x7fffffff { return false } }
		case 3:
			if client && s != nil || id == 0 || n != 4 { return false }
			if s != nil { drop_stream(s); delete_key(&streams, id) }
		case 0, 1, 9:
			// DATA, HEADERS, CONTINUATION
			if id % 2 != 1 ||
			   kind == 9 && continuation == 0 ||
			   s != nil && s.replied { return false }
			// DATA in flight after a reset still consumes connection credit,
			// including any padding (RFC 9113 sections 5.1 and 6.9).
			if kind == 0 && n > 0 {
				credit := []byte{0, 0, byte(n >> 8), byte(n)}
				if !frame2(conn, 8, 0, 0, credit) { return false }
				if s != nil && flags & 1 == 0 && !frame2(conn, 8, 0, id, credit) { return false }
			}
			if s == nil {
				if !client && kind == 0 && id <= conn.last_id { continue }
				if client || kind != 1 || id <= conn.last_id || len(streams) >= 32 { return false }
				conn.last_id = id
				s = new_stream(id, conn.initial)
				streams[id] = s
			}
			if kind != 9 && flags & 8 != 0 {
				if n == 0 || int(data[0]) >= n { return false }
				data = data[1:n - int(data[0])]
			}
			ended := flags & 1 != 0
			status := 0
			if kind == 0 {
				if !s.started || s.trailers { return false }
				if len(s.body) + len(data) > MAX_BODY {
					if client { return false }
					status = 413
				} else { append(&s.body, ..data) }
			} else {
				if kind == 1 {
					end_headers_stream = ended
					if flags & 32 != 0 { if len(data) < 5 { return false }; data = data[5:] }
				}
				if len(s.pending) + len(data) > 65536 { return false }
				append(&s.pending, ..data)
				if flags & 4 == 0 { continuation = id; continue }
				continuation, ended = 0, end_headers_stream
				ok: bool
				status, ok = decode(conn, s, s.pending[:], ended)
				clear(&s.pending)
				if !ok { return false }
				if client && s.status >= 200 && len(s.output) != 0 {
					// Read the final response, but never pool a half-sent request.
					s.output = nil
					conn.closing = true
				}
			}
			if status == 100 {
				if !headers2(conn, s, {}, {status = 100}) { return false }
			} else if ended || status != 0 {
				if client { return finish_response(s, req, out) }
				if !headers2(conn, s, {}, respond(conn, s, status)) { return false }
				// An early rejection is bodyless. End the response before
				// cancelling the rest of the upload with RST_STREAM(NO_ERROR).
				if !ended && !frame2(conn, 3, 0, id, []byte{0, 0, 0, 0}) { return false }
			}
		}
	}
}
