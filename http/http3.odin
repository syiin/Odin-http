#+private
package http

import "core:mem"

varint :: proc(buf: []byte) -> (int, int) {
	if len(buf) == 0 { return 0, 0 }
	n := 1 << (buf[0] >> 6)
	if len(buf) < n { return 0, 0 }
	return big(buf[:n]) & ((1 << uint(8 * n - 2)) - 1), n
}

consume :: proc(s: ^Stream, n: int) {
	copy(s.pending[:], s.pending[n:])
	resize(&s.pending, len(s.pending) - n)
}

frame3 :: proc(conn: ^Connection, s: ^Stream, kind: byte, data: []byte) -> bool {
	n := len(data)
	if n >= 1 << 30 { return false }
	// A four-byte length covers the full buffered body limit.
	head := []byte{kind, 0x80 | byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	return write_all(conn, head, s.quic) && write_all(conn, data, s.quic)
}

message3 :: proc(conn: ^Connection, s: ^Stream, req: Request, res: Response) -> bool {
	context.temp_allocator = mem.dynamic_arena_allocator(&s.arena)
	if !frame3(conn, s, 1, block(true, req, res)) { return false }
	if res.status == 100 { return true }
	body := res.status == 0 ? req.body : res.body
	if len(body) > 0 && !frame3(conn, s, 0, body) { return false }
	return SSL_stream_conclude(s.quic, 0) == 1
}

// With a zero-capacity QPACK table no encoder or decoder instructions are
// needed. Keep peer critical streams open until the connection closes.
control3 :: proc(conn: ^Connection, s: ^Stream) -> bool {
	if s.length < 0 {
		kind, n := varint(s.pending[:])
		if n == 0 { return true }
		if kind == 0 || kind == 2 || kind == 3 {
			for other in conn.uni { if other.length == kind { return false } }
		}
		s.length = kind
		consume(s, n)
	}
	if s.length != 0 { clear(&s.pending); return true }
	for {
		kind, n := varint(s.pending[:])
		size, m := varint(s.pending[n:])
		if size > 65536 { return false }
		if n == 0 || m == 0 || len(s.pending) < n + m + size { return true }
		if !s.started && kind != 4 || s.started && kind == 4 { return false }
		s.started = true
		if kind == 7 { conn.closing = true }
		consume(s, n + m + size)
	}
}

parse3 :: proc(conn: ^Connection, s: ^Stream) -> bool {
	for {
		kind, n := varint(s.pending[:])
		size, m := varint(s.pending[n:])
		if n == 0 || m == 0 { return true }
		if kind == 0 && size > MAX_BODY - len(s.body) {
			return conn.handler != nil && message3(conn, s, {}, respond(conn, s, 413))
		}
		if kind != 0 && size > 65536 { return false }
		if len(s.pending) < n + m + size { return true }
		data := s.pending[n + m:n + m + size]
		switch kind {
		case 0:
			if !s.started || s.trailers { return false }
			append(&s.body, ..data)
		case 1:
			status, ok := decode(conn, s, data, false)
			if !ok { return false }
			if status == 100 {
				if !message3(conn, s, {}, {status = 100}) { return false }
			} else if status != 0 { return message3(conn, s, {}, respond(conn, s, status)) }
		case 3, 4, 5, 7, 13:
			return false
		}
		consume(s, n + m + size)
	}
}

http3 :: proc(conn: ^Connection, req: Request, out: ^Response) -> bool {
	client := out != nil
	if conn.control == nil {
		if !client && !handshake(conn) { return false }
		conn.control = SSL_new_stream(conn.tls, 1)
		if conn.control == nil || !write_all(conn, []byte{0, 4, 0}, conn.control) { return false }
	}
	streams: [dynamic]^Stream
	defer {
		for s in streams { drop_stream(s) }
		delete(streams)
	}
	if client {
		q := SSL_new_stream(conn.tls, 0)
		if q == nil { return false }
		s := new_stream(int(SSL_get_stream_id(q)), 0, q)
		append(&streams, s)
		if !message3(conn, s, req, {}) { return false }
	}
	buf: [16384]byte
	for !expired(conn) {
		progress := false
		for {
			q := SSL_accept_stream(conn.tls, 1)
			if q == nil { break }
			id := int(SSL_get_stream_id(q))
			if id & 2 != 0 &&
			   len(conn.uni) <
				   8 { append(&conn.uni, new_stream(id, 0, q)) } else if id & 3 == 0 && !client && len(streams) < 32 { append(&streams, new_stream(id, 0, q)) } else { SSL_free(q); return false }
		}
		for s in conn.uni {
			ERR_clear_error()
			n := SSL_read(s.quic, &buf, len(buf))
			if n > 0 {
				append(&s.pending, ..buf[:n])
				if !control3(conn, s) { return false }
				progress = true
			} else if SSL_get_error(s.quic, n) != 2 { return false }
		}
		#reverse for s, i in streams {
			ERR_clear_error()
			n := SSL_read(s.quic, &buf, len(buf))
			if n > 0 {
				progress = true
				append(&s.pending, ..buf[:n])
				if !parse3(conn, s) { return false }
				if !s.replied { continue }
			} else {
				err := SSL_get_error(s.quic, n)
				if err == 2 || err == 3 { continue }
				if err == 6 && len(s.pending) == 0 {
					if client { return finish_response(s, req, out) }
					if !message3(conn, s, {}, respond(conn, s, 0)) { return false }
				} else if client { return false }
			}
			drop_stream(s)
			unordered_remove(&streams, i)
		}
		if !progress && !wait_io(conn, false) { return false }
	}
	return false
}
