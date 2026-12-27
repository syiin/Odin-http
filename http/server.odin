package http

import "core:fmt"
import "core:mem"
import "core:net"
import "core:sync"
import "core:thread"
import "core:time"

serve :: proc(server: Server) -> string {
	ep, ok := net.parse_endpoint(server.address)
	if !ok || server.handler == nil { return "missing address or handler" }
	if (server.key == "") != (server.cert == "") { return "set both TLS_CERT and TLS_KEY" }
	tcp, err := net.listen_tcp(ep)
	if err != nil { return "cannot bind TCP" }
	defer net.close(tcp)
	on := i32(1)
	if ioctl(i32(tcp), 0x5421, &on) != 0 { return "cannot configure TCP listener" }
	ep, _ = net.bound_endpoint(tcp)
	fds := [2]Poll{{fd = i32(tcp), events = 1}, {fd = -1, events = 1}}
	ctx, qctx, listener: rawptr
	alt: string
	defer {
		if listener != nil { SSL_free(listener) }
		if fds[1].fd >= 0 { close_fd(fds[1].fd) }
		SSL_CTX_free(ctx)
		SSL_CTX_free(qctx)
	}
	if server.cert != "" {
		alt = fmt.tprintf(`h3=":%d"; ma=3600`, ep.port)
		ctx, qctx = server_context(server, false), server_context(server, true)
		if ctx == nil || qctx == nil { return "cannot load TLS configuration" }
		udp, problem := net.make_bound_udp_socket(ep.address, ep.port)
		if problem != nil { return "cannot bind UDP" }
		fds[1].fd = i32(udp)
		listener = SSL_new_listener(qctx, 0)
		if listener == nil ||
		   SSL_set_fd(listener, i32(udp)) != 1 ||
		   SSL_set_blocking_mode(listener, 0) != 1 ||
		   SSL_listen(listener) != 1 {
			return "cannot start QUIC listener"
		}
	}
	fmt.printfln(
		"Listening on %s://%s",
		ctx == nil ? "http" : "https",
		net.endpoint_to_string(ep, context.temp_allocator),
	)
	workers: [dynamic]^thread.Thread
	stopping: bool
	defer {
		sync.atomic_store(&stopping, true)
		for w in workers { reap(w) }
		delete(workers)
	}
	for {
		if poll(&fds[0], 2, listener == nil ? 200 : 10) < 0 {
			if __errno_location()^ == 4 { continue }
			return "listener poll failed"
		}
		#reverse for w, i in workers {
			if thread.is_done(w) {
				reap(w)
				unordered_remove(&workers, i)
			}
		}
		if (fds[0].ready | fds[1].ready) & 0x38 != 0 { return "listener closed" }
		if listener != nil && SSL_handle_events(listener) != 1 { return "QUIC listener failed" }
		for index in 0 ..< 2 {
			conn := Connection {
				fd       = -1,
				handler  = server.handler,
				start    = time.tick_now(),
				version  = .HTTP1,
				stopping = &stopping,
			}
			if index == 0 {
				conn.alt = alt
				if fds[0].ready & 1 == 0 { continue }
				sock, _, failure := net.accept_tcp(tcp)
				if failure != nil { time.sleep(10 * time.Millisecond); continue }
				conn.fd = i32(sock)
				if ioctl(conn.fd, 0x5421, &on) != 0 { disconnect(&conn); continue }
				if ctx != nil {
					conn.tls = SSL_new(ctx)
					if conn.tls == nil ||
					   SSL_set_fd(conn.tls, conn.fd) != 1 { disconnect(&conn); continue }
				}
			} else {
				if listener == nil { continue }
				conn.tls = SSL_accept_connection(listener, 1)
				if conn.tls == nil { continue }
				conn.version = .HTTP3
			}
			if len(workers) >= 256 { disconnect(&conn); continue }
			w := thread.create(worker)
			w.data = new_clone(conn)
			append(&workers, w)
			thread.start(w)
		}
	}
}

@(private)
reap :: proc(w: ^thread.Thread) {
	thread.join(w)
	// Only the listener thread uses the caller's allocator.
	free((^Connection)(w.data))
	thread.destroy(w)
}

@(private)
worker :: proc(t: ^thread.Thread) {
	mask := block_pipe()
	defer restore_pipe(&mask)
	conn := (^Connection)(t.data)
	defer disconnect(conn)
	if conn.version == .HTTP3 {
		if SSL_set_blocking_mode(conn.tls, 0) != 1 ||
		   SSL_set_default_stream_mode(conn.tls, 0) != 1 { return }
	} else if conn.tls != nil && !handshake(conn) { return }
	if conn.version == .HTTP2 { http2(conn, {}, nil); return }
	if conn.version == .HTTP3 { http3(conn, {}, nil); return }
	arena: mem.Dynamic_Arena
	mem.dynamic_arena_init(&arena)
	defer mem.dynamic_arena_destroy(&arena)
	context.temp_allocator = mem.dynamic_arena_allocator(&arena)
	r := Reader {
		client = conn,
	}
	for {
		mem.dynamic_arena_reset(&arena)
		conn.start = time.tick_now()
		if r.first == r.end {
			r.first, r.end = 0, 0
			if fill(&r) != 0 { return }
		}
		msg: Message
		status := read_head(&r, &msg)
		body: [dynamic]byte
		defer delete(body)
		if status == 0 {
			if msg.expect_continue && !msg.http10 && (msg.chunked || msg.length > 0) {
				if !write_all(conn, bytes("HTTP/1.1 100 Continue\r\n\r\n")) { return }
			}
			status = msg.chunked ? read_chunks(&r, &body) : read_bytes(&r, &body, msg.length)
		}
		msg.request.body = body[:]
		res := Response {
			status = status,
		}
		if sync.atomic_load(conn.stopping) { return }
		if status == 0 { res = conn.handler(msg.request) }
		if msg.http10 { res.chunked = false }
		finish := msg.close || msg.http10 || status != 0
		conn.start = time.tick_now()
		if !reply1(conn, prepare(msg.request, res, conn.alt), finish) { return }
		if finish {
			if conn.tls == nil {
				net.shutdown(net.TCP_Socket(conn.fd), .Send)
				for time.tick_since(conn.start) < 10 * time.Millisecond &&
				    recv(conn.fd, &r.buf, len(r.buf), 0) > 0 {  }
			}
			return
		}
	}
}
