package http

import "core:fmt"
import "core:mem"
import "core:slice"
import "core:strings"
import "core:sync"
import "core:time"

@(private)
Pool :: struct {
	mutex:   sync.Mutex,
	ctx:     rawptr,
	version: Version,
	origin:  string,
	idle:    Connection,
}

open :: proc(ca_file := "", version := Version.Auto) -> (Client, string) {
	ctx := SSL_CTX_new(version == .HTTP3 ? OSSL_QUIC_client_method() : TLS_client_method())
	if ctx == nil { return 0, "cannot create TLS context" }
	SSL_CTX_set_verify(ctx, 1, nil)
	if (ca_file == "" ? SSL_CTX_set_default_verify_paths(ctx) : SSL_CTX_load_verify_locations(ctx, z(ca_file), nil)) !=
		   1 ||
	   version != .HTTP3 && SSL_CTX_ctrl(ctx, 123, 0x303, nil) != 1 {
		SSL_CTX_free(ctx)
		return 0, "cannot configure certificate verification"
	}
	p := new(Pool)
	p.ctx, p.version, p.idle.fd = ctx, version, -1
	return Client(uintptr(p)), ""
}

close :: proc(client: Client) {
	if client == 0 { return }
	mask := block_pipe()
	defer restore_pipe(&mask)
	p := (^Pool)(uintptr(client))
	disconnect(&p.idle)
	delete(p.origin)
	SSL_CTX_free(p.ctx)
	free(p)
}

release :: proc(res: ^Response) {
	for f in res.headers { delete(f.name); delete(f.value) }
	delete(res.headers)
	delete(res.body)
	res^ = {}
}

@(private)
save :: proc(out: ^Response, status: int, fields: []Header, body: []byte) {
	out.status = status
	out.headers = make([]Header, len(fields))
	for f, i in fields { out.headers[i] = {strings.clone(f.name), strings.clone(f.value)} }
	out.body = slice.clone(body)
}

send :: proc(client: Client, request: Request) -> (Response, string) {
	if client == 0 ||
	   request.method == "" ||
	   token_length(request.method) !=
		   len(request.method) { return {}, "invalid client or method" }
	if len(request.body) > MAX_BODY { return {}, "body exceeds 16 MiB" }
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	defer mem.dynamic_arena_destroy(&arena)
	context.temp_allocator = mem.dynamic_arena_allocator(&arena)
	req := request
	url, _, _ := strings.partition(req.target, "#")
	scheme, _, rest := strings.partition(url, "://")
	secure := strings.equal_fold(scheme, "https")
	if !secure &&
	   !strings.equal_fold(scheme, "http") { return {}, "expected an absolute HTTP URL" }
	i := strings.index_any(rest, "/?")
	if i < 0 { i = len(rest) }
	authority := rest[:i]
	if !valid_authority(authority) ||
	   !valid_uri_chars(rest[i:], ":@,/?") { return {}, "invalid URL" }
	req.target = rest[i:]
	if !strings.has_prefix(req.target, "/") { req.target = fmt.tprintf("/%s", req.target) }
	fields := make([dynamic]Header, context.temp_allocator)
	host := authority
	for f in req.headers {
		if !valid_field(f) { return {}, "invalid header" }
		if strings.equal_fold(f.name, "Host") {
			if !valid_authority(f.value) { return {}, "invalid Host" }
			host = f.value
		} else if !transport_field(f.name) { append(&fields, f) }
	}
	append(&fields, Header{"Host", host})
	if len(req.body) != 0 || req.method == "POST" || req.method == "PUT" || req.method == "PATCH" {
		append(&fields, Header{"Content-Length", fmt.tprint(len(req.body))})
	}
	req.headers = fields[:]
	p := (^Pool)(uintptr(client))
	origin := fmt.tprintf("%s://%s", scheme, authority)
	// Lease an idle socket exclusively. Concurrent sends can dial independently.
	mask := block_pipe()
	defer restore_pipe(&mask)
	conn := Connection {
		fd = -1,
	}
	sync.mutex_lock(&p.mutex)
	if p.origin == origin { conn, p.idle = p.idle, Connection {
				fd = -1,
			} }
	sync.mutex_unlock(&p.mutex)
	defer disconnect(&conn)
	if conn.fd >= 0 {
		fd := Poll {
			fd     = conn.fd,
			events = 1,
		}
		if time.tick_since(conn.start) > 4 * time.Second ||
		   conn.version == .HTTP1 && poll(&fd, 1, 0) != 0 { disconnect(&conn) }
	}
	conn.start = time.tick_now()
	if conn.fd < 0 &&
	   !dial(
			   &conn,
			   authority,
			   secure,
			   p.ctx,
			   p.version,
		   ) { return {}, "connection or TLS verification failed" }
	res := Response {
		version = conn.version,
	}
	ok := false
	#partial switch conn.version {
	case .HTTP1:
		ok = http1(&conn, req, &res)
	case .HTTP2:
		ok = http2(&conn, req, &res)
	case .HTTP3:
		ok = http3(&conn, req, &res)
	}
	if !ok { return {}, "invalid, incomplete or oversized HTTP response" }
	if !conn.closing {
		sync.mutex_lock(&p.mutex)
		delete(p.origin)
		p.origin = strings.clone(origin)
		p.idle, conn = conn, p.idle
		sync.mutex_unlock(&p.mutex)
	}
	return res, ""
}
