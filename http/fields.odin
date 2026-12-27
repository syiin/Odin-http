#+private
package http

import "core:fmt"
import "core:mem"
import "core:strings"
import "core:time"

// Only the compression decoders are external. Neither library owns an HTTP
// connection, parses frames, or sees the application request or response.
HPair :: struct {
	name, value: [^]byte,
	n, m:        int,
	flags:       byte,
}
QPair :: struct {
	name, value: rawptr,
	token:       i32,
	flags:       byte,
}
Vec :: struct {
	data: [^]byte,
	len:  int,
}
foreign import hpack "system:nghttp2"
foreign hpack {
	nghttp2_hd_inflate_new :: proc(out: ^rawptr) -> i32 ---
	nghttp2_hd_inflate_del :: proc(d: rawptr) ---
	nghttp2_hd_inflate_hd2 :: proc(d: rawptr, field: ^HPair, flags: ^i32, buf: rawptr, size: int, final: i32) -> int ---
	nghttp2_hd_inflate_end_headers :: proc(d: rawptr) -> i32 ---
}
foreign import qpack "system:nghttp3"
foreign qpack {
	nghttp3_mem_default :: proc() -> rawptr ---
	nghttp3_qpack_decoder_new :: proc(out: ^rawptr, capacity, blocked: int, alloc: rawptr) -> i32 ---
	nghttp3_qpack_decoder_del :: proc(d: rawptr) ---
	nghttp3_qpack_stream_context_new :: proc(out: ^rawptr, id: i64, alloc: rawptr) -> i32 ---
	nghttp3_qpack_stream_context_del :: proc(s: rawptr) ---
	nghttp3_qpack_decoder_read_request :: proc(d, s: rawptr, field: ^QPair, flags: ^byte, buf: rawptr, size: int, final: i32) -> int ---
	nghttp3_rcbuf_get_buf :: proc(p: rawptr) -> Vec ---
	nghttp3_rcbuf_decref :: proc(p: rawptr) ---
}

Stream :: struct {
	arena:                                  mem.Dynamic_Arena,
	id, window, length, status, field_size: int,
	fields:                                 [dynamic]Header,
	body, pending:                          [dynamic]byte,
	output:                                 []byte,
	quic:                                   rawptr,
	started, trailers, replied:             bool,
}

new_stream :: proc(id, window: int, quic: rawptr = nil) -> ^Stream {
	s := new(Stream)
	s.id, s.window, s.length, s.quic = id, window, -1, quic
	mem.dynamic_arena_init(&s.arena)
	return s
}

drop_stream :: proc(s: ^Stream) {
	if s.quic != nil { SSL_free(s.quic) }
	delete(s.body)
	delete(s.pending)
	delete(s.fields)
	mem.dynamic_arena_destroy(&s.arena)
	free(s)
}

// RFC 7541 §5.1. Send literal names and values without indexing. QPACK's
// zero Required Insert Count keeps streams independent of encoder updates.
literal :: proc(b: ^[dynamic]byte, text: string, prefix, mask: byte) {
	n := len(text)
	append(b, prefix | byte(min(n, int(mask))))
	if n >= int(mask) {
		n -= int(mask)
		for n >= 128 { append(b, byte(n) | 128); n >>= 7 }
		append(b, byte(n))
	}
	append(b, ..bytes(text))
}

block :: proc(quic: bool, req: Request, res: Response) -> []byte {
	b := make([dynamic]byte, context.temp_allocator)
	if quic { append(&b, 0, 0) }
	fields := make([dynamic]Header, context.temp_allocator)
	if res.status != 0 {
		append(&fields, Header{":status", fmt.tprint(res.status)})
		append(&fields, ..res.headers)
	} else {
		append(
			&fields,
			Header{":method", req.method},
			Header{":authority", header(req.headers, "Host")},
		)
		if req.method !=
		   "CONNECT" { append(&fields, Header{":scheme", "https"}, Header{":path", req.target}) }
		append(&fields, ..req.headers)
	}
	for f in fields {
		if strings.equal_fold(f.name, "Host") { continue }
		name := strings.to_lower(f.name, context.temp_allocator)
		if quic { literal(&b, name, 0x20, 7) } else { append(&b, 0); literal(&b, name, 0, 127) }
		literal(&b, f.value, 0, 127)
	}
	return b[:]
}

add_field :: proc(s: ^Stream, name, value: string) -> bool {
	s.field_size += len(name) + len(value) + 32
	if s.field_size > 65536 || name == "" || strings.trim(value, OWS) != value { return false }
	for ch in bytes(name) { if ch >= 'A' && ch <= 'Z' { return false } }
	if !valid_field({strings.trim_prefix(name, ":"), value}) { return false }
	if name[0] == ':' {
		if s.started || value == "" { return false }
		for f in s.fields { if f.name[0] != ':' || f.name == name { return false } }
	} else if name == "content-length" {
		n, err := size(value, 10)
		if s.started || err != 0 || s.length != -1 && n != s.length { return false }
		s.length = n
	} else if connection_field(name) || name == "te" && value != "trailers" { return false }
	if !s.started { append(&s.fields, Header{strings.clone(name, context.temp_allocator), strings.clone(value, context.temp_allocator)}) }
	return true
}

inflate :: proc(conn: ^Connection, s: ^Stream, data: []byte) -> bool {
	buf := data
	if conn.version == .HTTP2 {
		for {
			pair: HPair
			flags: i32
			n := nghttp2_hd_inflate_hd2(conn.inflater, &pair, &flags, raw_data(buf), len(buf), 1)
			if n < 0 || n == 0 && flags == 0 { return false }
			buf = buf[n:]
			if flags & 2 != 0 &&
			   !add_field(
					   s,
					   string(pair.name[:pair.n]),
					   string(pair.value[:pair.m]),
				   ) { return false }
			if flags & 1 !=
			   0 { return len(buf) == 0 && nghttp2_hd_inflate_end_headers(conn.inflater) == 0 }
		}
	}
	d, sc: rawptr
	alloc := nghttp3_mem_default()
	if nghttp3_qpack_decoder_new(&d, 0, 0, alloc) != 0 { return false }
	defer nghttp3_qpack_decoder_del(d)
	if nghttp3_qpack_stream_context_new(&sc, i64(s.id), alloc) != 0 { return false }
	defer nghttp3_qpack_stream_context_del(sc)
	for {
		pair: QPair
		flags: byte
		n := nghttp3_qpack_decoder_read_request(d, sc, &pair, &flags, raw_data(buf), len(buf), 1)
		if n < 0 || flags & 4 != 0 || n == 0 && flags == 0 { return false }
		buf = buf[n:]
		if flags & 1 != 0 {
			name, value := nghttp3_rcbuf_get_buf(pair.name), nghttp3_rcbuf_get_buf(pair.value)
			ok := add_field(s, string(name.data[:name.len]), string(value.data[:value.len]))
			nghttp3_rcbuf_decref(pair.name)
			nghttp3_rcbuf_decref(pair.value)
			if !ok { return false }
		}
		if flags & 2 != 0 { return len(buf) == 0 }
	}
}

decode :: proc(conn: ^Connection, s: ^Stream, data: []byte, ended: bool) -> (int, bool) {
	context.temp_allocator = mem.dynamic_arena_allocator(&s.arena)
	if s.trailers || !inflate(conn, s, data) { return 0, false }
	if s.started { s.trailers = true; return 0, true }
	fields := s.fields[:]
	s.started = true
	if conn.handler == nil {
		code := header(fields, ":status")
		status, err := size(code, 10)
		if len(code) != 3 ||
		   err != 0 ||
		   status < 100 ||
		   status == 101 ||
		   status > 599 { return 0, false }
		for f in fields { if f.name[0] == ':' && f.name != ":status" { return 0, false } }
		if status < 200 { clear(&s.fields); s.started = false; s.length = -1; return 0, !ended }
		s.status = status
		return 0, true
	}
	method, authority := header(fields, ":method"), header(fields, ":authority")
	path, scheme := header(fields, ":path"), header(fields, ":scheme")
	host := header(fields, "host")
	if authority == "" { authority = host }
	if method == "" ||
	   token_length(method) != len(method) ||
	   !valid_authority(authority) ||
	   host != "" && !strings.equal_fold(host, authority) { return 400, true }
	if method == "CONNECT" {
		if scheme != "" || path != "" || !valid_authority(authority, true) { return 400, true }
	} else if scheme != "https" || !valid_target(method, path) { return 400, true }
	for f in fields {
		if f.name[0] == ':' &&
		   f.name != ":method" &&
		   f.name != ":authority" &&
		   f.name != ":scheme" &&
		   f.name != ":path" { return 400, true }
	}
	expect := false
	for f in fields {
		if f.name != "expect" { continue }
		value := f.value
		for {
			item, comma, tail := strings.partition(value, ",")
			if !strings.equal_fold(strings.trim(item, OWS), "100-continue") { return 417, true }
			expect = true
			if comma == "" { break }
			value = tail
		}
	}
	if host == "" { append(&s.fields, Header{"host", authority}) }
	if s.length > MAX_BODY { return 413, true }
	if expect && !ended && s.length != 0 { return 100, true }
	return 0, true
}

regular :: proc(fields: []Header) -> []Header {
	for f, i in fields { if f.name[0] != ':' { return fields[i:] } }
	return nil
}

respond :: proc(conn: ^Connection, s: ^Stream, failure: int) -> Response {
	status := failure
	context.temp_allocator = mem.dynamic_arena_allocator(&s.arena)
	fields := s.fields[:]
	req := Request {
		header(fields, ":method"),
		header(fields, ":path"),
		regular(fields),
		s.body[:],
		conn.version,
	}
	if req.method == "CONNECT" { req.target = header(fields, ":authority") }
	if status == 0 && (!s.started || s.length >= 0 && s.length != len(s.body)) { status = 400 }
	res := Response {
		status = status,
	}
	if expired(conn) { return {status = 408} }
	if status == 0 { res = conn.handler(req) }
	conn.start = time.tick_now()
	s.replied = true
	return prepare(req, res, conn.alt)
}

finish_response :: proc(s: ^Stream, req: Request, out: ^Response) -> bool {
	if !s.started { return false }
	if req.method == "HEAD" || s.status == 204 || s.status == 304 {
		if len(s.body) != 0 { return false }
	} else if s.length >= 0 && s.length != len(s.body) { return false }
	save(out, s.status, regular(s.fields[:]), s.body[:])
	return true
}
