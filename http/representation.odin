#+private
package http

import "core:c/libc"
import "core:fmt"
import "core:strings"
import "core:time"

bytes :: proc(s: string) -> []byte { return transmute([]byte)s }
z :: proc(s: string) -> cstring { return strings.clone_to_cstring(s, context.temp_allocator) }

date :: proc() -> string {
	now := time.now()
	year, month, day := time.date(now)
	h, m, s := time.clock(now)
	return fmt.tprintf(
		"%s, %02d %s %04d %02d:%02d:%02d GMT",
		fmt.tprint(time.weekday(now))[:3],
		day,
		fmt.tprint(month)[:3],
		year,
		h,
		m,
		s,
	)
}

foreign import c "system:c"
foreign c {
	strptime :: proc(input, format: cstring, tm: ^libc.tm) -> cstring ---
	timegm :: proc(tm: ^libc.tm) -> i64 ---
}

timestamp :: proc(s: string) -> (i64, bool) {
	if s == "" { return 0, false }
	for format in ([]cstring{"%a, %d %b %Y %T GMT", "%A, %d-%b-%y %T GMT", "%a %b %e %T %Y"}) {
		tm: libc.tm
		end := strptime(z(s), format, &tm)
		if end != nil && string(end) == "" { return timegm(&tm), true }
	}
	return 0, false
}

matches :: proc(fields: []Header, name, tag: string, weak: bool) -> (present, matched: bool) {
	for field in fields {
		if !strings.equal_fold(field.name, name) { continue }
		present = true
		s := field.value
		if s == "*" { return true, true }
		// A quoted opaque tag can itself contain a comma.
		for s != "" {
			s = strings.trim_left(s, ", \t")
			quoted := strings.trim_prefix(s, "W/")
			if !strings.has_prefix(quoted, `"`) { break }
			i := strings.index_byte(quoted[1:], '"')
			if i < 0 { break }
			tail := strings.trim_left(quoted[i + 2:], OWS)
			if tail != "" && tail[0] != ',' { break }
			if quoted[:i + 2] == strings.trim_prefix(tag, "W/") &&
			   (weak || quoted == s && strings.has_prefix(tag, `"`)) { return true, true }
			s = tail
		}
	}
	return
}

condition :: proc(req: Request, res: Response) -> int {
	tag := header(res.headers, "ETag")
	modified, known := timestamp(header(res.headers, "Last-Modified"))
	if present, ok := matches(req.headers, "If-Match", tag, false); present {
		if !ok { return 412 }
	} else if since, valid := timestamp(header(req.headers, "If-Unmodified-Since"));
	   known && valid && modified > since { return 412 }
	if present, ok := matches(req.headers, "If-None-Match", tag, true); present {
		if ok { return 304 }
	} else if since, valid := timestamp(header(req.headers, "If-Modified-Since"));
	   known && valid && modified <= since { return 304 }
	if req.method != "GET" || header(req.headers, "Range") == "" { return 200 }
	if v := header(req.headers, "If-Range"); v != "" && !(v == tag && v[0] == '"') {
		if t, valid := timestamp(v); !valid || !known || modified != t { return 200 }
	}
	return 206
}

Span :: struct {
	start, end: int,
}

select_ranges :: proc(spec: string, res: ^Response, fields: ^[dynamic]Header) {
	unit, eq, list := strings.partition(spec, "=")
	if !strings.equal_fold(unit, "bytes") || eq == "" { return }
	n := len(res.body)
	parts: [dynamic]Span
	defer delete(parts)
	total := 0
	for item in strings.split_iterator(&list, ",") {
		left, dash, right := strings.partition(strings.trim(item, OWS), "-")
		if dash == "" || len(parts) >= 16 { return }
		a, b := 0, n
		if left == "" {
			count, err := size(right, 10)
			if err != 0 { return }
			a = max(0, n - count)
		} else {
			first, err := size(left, 10)
			if err != 0 { return }
			a = first
			if right != "" {
				last, problem := size(right, 10)
				if problem != 0 || last < a { return }
				b = min(n - 1, last) + 1
			}
		}
		if a >= b { continue }
		total += b - a
		if total > n { return }
		append(&parts, Span{a, b})
	}
	res.chunked = false
	if len(parts) == 0 {
		res.status, res.body = 416, nil
		append(fields, Header{"Content-Range", fmt.tprintf("bytes */%d", n)})
		return
	}
	res.status = 206
	if len(parts) == 1 {
		p := parts[0]
		append(
			fields,
			Header{"Content-Range", fmt.tprintf("bytes %d-%d/%d", p.start, p.end - 1, n)},
		)
		res.body = res.body[p.start:p.end]
		return
	}
	boundary := fmt.tprintf("odin-%x", time.to_unix_nanoseconds(time.now()))
	content := header(res.headers, "Content-Type")
	for f, i in fields^ { if strings.equal_fold(f.name, "Content-Type") { unordered_remove(fields, i); break } }
	append(
		fields,
		Header{"Content-Type", fmt.tprintf("multipart/byteranges; boundary=%s", boundary)},
	)
	out := make([dynamic]byte, context.temp_allocator)
	for p in parts {
		append(&out, ..bytes(fmt.tprintf("--%s\r\n", boundary)))
		if content != "" { append(&out, ..bytes(fmt.tprintf("Content-Type: %s\r\n", content))) }
		append(
			&out,
			..bytes(fmt.tprintf("Content-Range: bytes %d-%d/%d\r\n\r\n", p.start, p.end - 1, n)),
		)
		append(&out, ..res.body[p.start:p.end])
		append(&out, '\r', '\n')
	}
	append(&out, ..bytes(fmt.tprintf("--%s--\r\n", boundary)))
	res.body = out[:]
}

transport_field :: proc(name: string) -> bool {
	return strings.equal_fold(name, "Content-Length") || strings.equal_fold(name, "Trailer") || connection_field(name)
}

connection_field :: proc(name: string) -> bool {
	for key in ([]string{"Transfer-Encoding", "Connection", "Proxy-Connection", "Keep-Alive", "Upgrade"}) {
		if strings.equal_fold(name, key) { return true }
	}
	return false
}

valid_field :: proc(h: Header) -> bool {
	if h.name == "" || token_length(h.name) != len(h.name) { return false }
	for c in bytes(h.value) { if c == 127 || c < 32 && c != '\t' { return false } }
	return true
}

prepare :: proc(req: Request, original: Response, alt: string) -> Response {
	res := original
	if res.status == 0 { res.status = 200 }
	for f in res.headers { if !valid_field(f) { res = {
				status = 500,
			}; break } }
	if res.status < 200 || res.status > 599 { res = {
			status = 500,
		} }
	fields := make([dynamic]Header, context.temp_allocator)
	append(&fields, Header{"Date", date()})
	if alt != "" { append(&fields, Header{"Alt-Svc", alt}) }
	for f in res.headers {
		if !transport_field(f.name) && !strings.equal_fold(f.name, "Date") { append(&fields, f) }
	}
	if res.representation && res.status == 200 && (req.method == "GET" || req.method == "HEAD") {
		append(&fields, Header{"Accept-Ranges", "bytes"})
		status := condition(req, res)
		if status ==
		   206 { select_ranges(header(req.headers, "Range"), &res, &fields) } else if status != 200 { res.status, res.body, res.chunked = status, nil, false }
	}
	if res.status == 204 || res.status == 304 {
		res.body, res.chunked = nil, false
	} else if res.chunked && req.version == .HTTP1 && req.method != "HEAD" {
		append(&fields, Header{"Transfer-Encoding", "chunked"})
	} else {
		res.chunked = false
		append(&fields, Header{"Content-Length", fmt.tprint(len(res.body))})
	}
	if req.method == "HEAD" { res.body = nil }
	res.headers = fields[:]
	return res
}
