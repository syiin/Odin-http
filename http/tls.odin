#+private
package http

import "base:runtime"
import "core:net"
import "core:strings"
import "core:sync"
import "core:sys/posix"
import "core:time"

// OpenSSL 3.5. The QUIC listener shares its UDP socket with accepted connections.
foreign import ssl "system:ssl"
foreign import crypto "system:crypto"
foreign crypto {
	X509_VERIFY_PARAM_set1_ip_asc :: proc(param: rawptr, ip: cstring) -> i32 ---
	ERR_clear_error :: proc() ---
}
foreign ssl {
	TLS_server_method :: proc() -> rawptr ---
	TLS_client_method :: proc() -> rawptr ---
	OSSL_QUIC_server_method :: proc() -> rawptr ---
	OSSL_QUIC_client_method :: proc() -> rawptr ---
	SSL_CTX_new :: proc(method: rawptr) -> rawptr ---
	SSL_CTX_free :: proc(ctx: rawptr) ---
	SSL_CTX_set_domain_flags :: proc(ctx: rawptr, flags: u64) -> i32 ---
	SSL_CTX_ctrl :: proc(ctx: rawptr, cmd: i32, arg: int, ptr: rawptr) -> int ---
	SSL_CTX_use_certificate_chain_file :: proc(ctx: rawptr, path: cstring) -> i32 ---
	SSL_CTX_use_PrivateKey_file :: proc(ctx: rawptr, path: cstring, kind: i32) -> i32 ---
	SSL_CTX_check_private_key :: proc(ctx: rawptr) -> i32 ---
	SSL_CTX_set_alpn_select_cb :: proc(ctx: rawptr, cb: type_of(select_protocol), arg: rawptr) ---
	SSL_select_next_proto :: proc(out: ^rawptr, size: ^u8, protocols: rawptr, n: u32, offered: rawptr, m: u32) -> i32 ---
	SSL_CTX_load_verify_locations :: proc(ctx: rawptr, file, dir: cstring) -> i32 ---
	SSL_CTX_set_default_verify_paths :: proc(ctx: rawptr) -> i32 ---
	SSL_CTX_set_verify :: proc(ctx: rawptr, mode: i32, cb: rawptr) ---
	SSL_new :: proc(ctx: rawptr) -> rawptr ---
	SSL_free :: proc(s: rawptr) ---
	SSL_set_fd :: proc(s: rawptr, fd: i32) -> i32 ---
	SSL_get0_param :: proc(s: rawptr) -> rawptr ---
	SSL_set1_host :: proc(s: rawptr, host: cstring) -> i32 ---
	SSL_ctrl :: proc(s: rawptr, cmd: i32, arg: int, ptr: rawptr) -> int ---
	SSL_set_alpn_protos :: proc(s: rawptr, protocols: rawptr, n: u32) -> i32 ---
	SSL_get0_alpn_selected :: proc(s: rawptr, out: ^rawptr, n: ^u32) ---
	SSL_accept :: proc(s: rawptr) -> i32 ---
	SSL_connect :: proc(s: rawptr) -> i32 ---
	SSL_shutdown :: proc(s: rawptr) -> i32 ---
	SSL_read :: proc(s, data: rawptr, len: i32) -> i32 ---
	SSL_write :: proc(s, data: rawptr, len: i32) -> i32 ---
	SSL_get_error :: proc(s: rawptr, result: i32) -> i32 ---
	SSL_new_listener :: proc(ctx: rawptr, flags: u64) -> rawptr ---
	SSL_listen :: proc(listener: rawptr) -> i32 ---
	SSL_accept_connection :: proc(listener: rawptr, flags: u64) -> rawptr ---
	SSL_set_blocking_mode :: proc(s: rawptr, blocking: i32) -> i32 ---
	SSL_handle_events :: proc(s: rawptr) -> i32 ---
	SSL_set_default_stream_mode :: proc(s: rawptr, mode: u32) -> i32 ---
	SSL_new_stream :: proc(s: rawptr, flags: u64) -> rawptr ---
	SSL_accept_stream :: proc(s: rawptr, flags: u64) -> rawptr ---
	SSL_get_stream_id :: proc(s: rawptr) -> u64 ---
	SSL_stream_conclude :: proc(s: rawptr, flags: u64) -> i32 ---
	SSL_get_shutdown :: proc(s: rawptr) -> i32 ---
}

Poll :: struct {
	fd:            i32,
	events, ready: i16,
}
foreign import sys "system:c"
foreign sys {
	sigtimedwait :: proc(set: ^posix.sigset_t, info: rawptr, timeout: ^posix.timespec) -> i32 ---
	poll :: proc(fds: ^Poll, count: int, ms: i32) -> i32 ---
	ioctl :: proc(fd: i32, op: uint, arg: ^i32) -> i32 ---
	connect :: proc(fd: i32, addr: rawptr, size: u32) -> i32 ---
	getsockopt :: proc(fd, level, opt: i32, val: ^i32, size: ^u32) -> i32 ---
	socket :: proc(family, kind, proto: i32) -> i32 ---
	getaddrinfo :: proc(host, port: cstring, hints, out: rawptr) -> i32 ---
	freeaddrinfo :: proc(addr: rawptr) ---
	@(link_name = "close")
	close_fd :: proc(fd: i32) -> i32 ---
	@(link_name = "send")
	send_fd :: proc(fd: i32, p: rawptr, n: int, flags: i32) -> int ---
	recv :: proc(fd: i32, p: rawptr, n: int, flags: i32) -> int ---
	__errno_location :: proc() -> ^i32 ---
}
Addr :: struct {
	flags, family, kind, proto: i32,
	size:                       u32,
	addr, name:                 rawptr,
	next:                       ^Addr,
}

// OpenSSL writes directly to TCP. Block SIGPIPE only on this thread so a
// disconnected peer cannot terminate the process during a TLS write.
Pipe_Mask :: struct {
	set, old: posix.sigset_t,
}
block_pipe :: proc() -> (mask: Pipe_Mask) {
	posix.sigemptyset(&mask.set)
	posix.sigaddset(&mask.set, .SIGPIPE)
	posix.pthread_sigmask(.BLOCK, &mask.set, &mask.old)
	return
}
restore_pipe :: proc(mask: ^Pipe_Mask) {
	if posix.sigismember(&mask.old, .SIGPIPE) == 0 {
		zero: posix.timespec
		sigtimedwait(&mask.set, nil, &zero)
	}
	posix.pthread_sigmask(.SETMASK, &mask.old, nil)
}

Connection :: struct {
	fd:                       i32,
	tls, control, inflater:   rawptr,
	uni:                      [dynamic]^Stream,
	version:                  Version,
	handler:                  Handler,
	alt:                      string,
	start:                    time.Tick,
	closing:                  bool,
	stopping:                 ^bool,
	last_id, window, initial: int,
}

ALPN :: "\x02h2\x08http/1.1"
H3 :: "\x02h3"
select_protocol :: proc "c" (
	s: rawptr,
	out: ^rawptr,
	n: ^u8,
	offered: rawptr,
	m: u32,
	quic: rawptr,
) -> i32 {
	context = runtime.default_context()
	protocols := quic != nil ? H3 : ALPN
	if SSL_select_next_proto(out, n, raw_data(protocols), u32(len(protocols)), offered, m) ==
	   1 { return 0 }
	return 2
}

server_context :: proc(cfg: Server, quic: bool) -> rawptr {
	ctx := SSL_CTX_new(quic ? OSSL_QUIC_server_method() : TLS_server_method())
	if ctx == nil { return nil }
	if SSL_CTX_use_certificate_chain_file(ctx, z(cfg.cert)) != 1 ||
	   SSL_CTX_use_PrivateKey_file(ctx, z(cfg.key), 1) != 1 ||
	   SSL_CTX_check_private_key(ctx) != 1 ||
	   (quic && SSL_CTX_set_domain_flags(ctx, 2) != 1) ||
	   (!quic && SSL_CTX_ctrl(ctx, 123, 0x303, nil) != 1) {
		SSL_CTX_free(ctx)
		return nil
	}
	SSL_CTX_set_alpn_select_cb(ctx, select_protocol, quic ? ctx : nil)
	return ctx
}

expired :: proc(conn: ^Connection) -> bool {
	if conn.stopping != nil && sync.atomic_load(conn.stopping) { return true }
	limit := conn.handler == nil ? 20 * time.Second : REQUEST_TIMEOUT
	return time.tick_since(conn.start) >= limit
}

wait_io :: proc(conn: ^Connection, write: bool) -> bool {
	if expired(conn) { return false }
	p := Poll {
		fd     = conn.fd,
		events = write ? 4 : 1,
	}
	if conn.version == .HTTP3 {
		poll(&p, 1, 2)
		return SSL_handle_events(conn.tls) == 1 && SSL_get_shutdown(conn.tls) == 0
	}
	for !expired(conn) {
		if poll(&p, 1, 100) > 0 { return true }
	}
	return false
}

handshake :: proc(conn: ^Connection) -> bool {
	for {
		ERR_clear_error()
		n := conn.handler != nil ? SSL_accept(conn.tls) : SSL_connect(conn.tls)
		if n == 1 { break }
		err := SSL_get_error(conn.tls, n)
		if err != 2 && err != 3 || !wait_io(conn, err == 3) { return false }
	}
	if conn.version != .HTTP3 {
		p: rawptr
		n: u32
		SSL_get0_alpn_selected(conn.tls, &p, &n)
		conn.version = n == 2 && string(([^]byte)(p)[:2]) == "h2" ? .HTTP2 : .HTTP1
	}
	return true
}

receive :: proc(conn: ^Connection, buf: []byte) -> int {
	for !expired(conn) {
		if conn.tls == nil {
			n := recv(conn.fd, raw_data(buf), len(buf), 0)
			if n >= 0 { return n }
			if __errno_location()^ != 11 || !wait_io(conn, false) { break }
		} else {
			ERR_clear_error()
			n := SSL_read(conn.tls, raw_data(buf), i32(len(buf)))
			if n > 0 { return int(n) }
			err := SSL_get_error(conn.tls, n)
			if err == 6 { return 0 }
			if err != 2 && err != 3 || !wait_io(conn, err == 3) { break }
		}
	}
	return -1
}

write_all :: proc(conn: ^Connection, data: []byte, stream: rawptr = nil) -> bool {
	s := stream != nil ? stream : conn.tls
	for pos := 0; pos < len(data); {
		if expired(conn) { return false }
		if s == nil {
			n := send_fd(conn.fd, &data[pos], len(data) - pos, 0x4000)
			if n > 0 { pos += n; continue }
			if __errno_location()^ != 11 || !wait_io(conn, true) { return false }
		} else {
			ERR_clear_error()
			n := SSL_write(s, &data[pos], i32(min(16384, len(data) - pos)))
			if n > 0 { pos += int(n); continue }
			err := SSL_get_error(s, n)
			if err != 2 && err != 3 ||
			   !wait_io(conn, err == 3 && conn.version != .HTTP3) { return false }
		}
	}
	return true
}

disconnect :: proc(conn: ^Connection) {
	for s in conn.uni { drop_stream(s) }
	delete(conn.uni)
	if conn.control != nil { SSL_free(conn.control) }
	if conn.inflater != nil { nghttp2_hd_inflate_del(conn.inflater) }
	if conn.tls != nil { SSL_shutdown(conn.tls); SSL_free(conn.tls) }
	if conn.fd >= 0 { close_fd(conn.fd) }
	conn^ = {
		fd = -1,
	}
}

dial :: proc(
	conn: ^Connection,
	authority: string,
	secure: bool,
	ctx: rawptr,
	version: Version,
) -> bool {
	host, sep, port := strings.partition(authority, ":")
	if authority[0] == '[' {
		i := strings.index_byte(authority, ']')
		host = authority[1:i]
		_, sep, port = strings.partition(authority[i + 1:], ":")
	}
	if sep == "" { port = secure ? "443" : "80" }
	quic := version == .HTTP3
	hints := Addr {
		kind = quic ? 2 : 1,
	}
	first: ^Addr
	if getaddrinfo(z(host), z(port), &hints, &first) != 0 { return false }
	defer freeaddrinfo(first)
	start := conn.start
	for a := first; a != nil; a = a.next {
		conn.start = start
		conn.fd = socket(a.family, a.kind | 0x80800, a.proto)
		if conn.fd < 0 { continue }
		connected := connect(conn.fd, a.addr, a.size) == 0
		problem: i32
		length := u32(4)
		if connected ||
		   __errno_location()^ == 115 &&
			   wait_io(conn, true) &&
			   getsockopt(conn.fd, 1, 4, &problem, &length) == 0 &&
			   problem == 0 {
			conn.version = .HTTP1
			if !secure { return version == .Auto || version == .HTTP1 }
			// A UDP connect alone does not establish reachability.
			if negotiate(conn, host, ctx, version) { return true }
		}
		disconnect(conn)
	}
	return false
}

negotiate :: proc(conn: ^Connection, host: string, ctx: rawptr, version: Version) -> bool {
	s := SSL_new(ctx)
	conn.tls = s
	if s == nil || SSL_set_fd(s, conn.fd) != 1 { return false }
	if net.parse_address(host) != nil {
		if X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(s), z(host)) != 1 { return false }
	} else if SSL_set1_host(s, z(host)) != 1 ||
	   SSL_ctrl(s, 55, 0, rawptr(z(host))) != 1 { return false }
	protocols := ALPN
	if version == .HTTP1 { protocols = ALPN[3:] }
	if version == .HTTP2 { protocols = ALPN[:3] }
	if version == .HTTP3 {
		protocols = H3
		conn.version = .HTTP3
		if SSL_set_default_stream_mode(s, 0) != 1 ||
		   SSL_set_blocking_mode(s, 0) != 1 { return false }
	}
	return(
		SSL_set_alpn_protos(s, raw_data(protocols), u32(len(protocols))) == 0 &&
		handshake(conn) &&
		(version == .Auto || conn.version == version) \
	)
}
