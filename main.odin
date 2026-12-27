package main

import "core:fmt"
import "core:os"
import "core:strconv"
import "core:strings"
import "http"

DEFAULT_PORT :: 8080
HELLO :: "Hello, World!"

hello_headers := [?]http.Header{
	{"Content-Type", "text/plain; charset=utf-8"},
	{"ETag", `"hello-world-1"`},
	{"Last-Modified", "Wed, 01 Jan 2025 00:00:00 GMT"},
}
binary_headers := [?]http.Header{{"Content-Type", "application/octet-stream"}}
allow := [?]http.Header{{"Allow", "GET, HEAD, OPTIONS"}}
allow_echo := [?]http.Header{{"Allow", "GET, HEAD, OPTIONS, POST"}}

demo :: proc(req: http.Request) -> http.Response {
	path, _, _ := strings.partition(req.target, "?")
	if !strings.has_prefix(path, "/") {
		_, _, authority := strings.partition(path, "://")
		if i := strings.index_byte(authority, '/'); i >= 0 { path = authority[i:] }
	}
	allowed := path == "/echo" ? allow_echo[:] : allow[:]
	switch req.method {
	case "GET", "HEAD":
		return {status = 200, headers = hello_headers[:], body = transmute([]byte)string(HELLO),
		        representation = true, chunked = path == "/chunked"}
	case "OPTIONS": return {status = 204, headers = allowed}
	case "POST":
		if path == "/echo" { return {status = 200, headers = binary_headers[:], body = req.body} }
	case "PUT", "DELETE", "TRACE", "CONNECT", "PATCH":
	case: return {status = 501}
	}
	return {status = 405, headers = allowed}
}

env :: proc(name: string) -> string {
	value, _ := os.lookup_env(name, context.temp_allocator)
	return value
}

run_client :: proc(method, url: string) -> string {
	version: http.Version
	switch env("HTTP_VERSION") {
	case "":
	case "1", "1.1": version = .HTTP1
	case "2": version = .HTTP2
	case "3": version = .HTTP3
	case: return "invalid HTTP_VERSION (use 1.1, 2 or 3)"
	}
	client, err := http.open(env("CA_FILE"), version)
	if err != "" { return err }
	defer http.close(client)
	body := make([dynamic]byte)
	defer delete(body)
	if method == "POST" {
		buf: [16384]byte
		for {
			n, failure := os.read(os.stdin, buf[:])
			if len(body)+n > http.MAX_BODY { return "body exceeds 16 MiB" }
			append(&body, ..buf[:n])
			if failure == .EOF { break }
			if failure != nil { return "cannot read stdin" }
		}
	}
	response, failure := http.send(client, {method = method, target = url, body = body[:]})
	if failure != "" { return failure }
	defer http.release(&response)
	protocol := response.version == .HTTP1 ? "1.1" : fmt.tprint(int(response.version))
	fmt.eprintfln("HTTP/%s %d", protocol, response.status)
	if n, write_err := os.write(os.stdout, response.body); write_err != nil || n != len(response.body) {
		return "cannot write stdout"
	}
	return ""
}

main :: proc() {
	if len(os.args) != 1 {
		if len(os.args) != 4 || os.args[1] != "client" {
			fmt.eprintln("usage: odin-http [client METHOD URL]")
			os.exit(1)
		}
		if err := run_client(os.args[2], os.args[3]); err != "" {
			fmt.eprintln(err)
			os.exit(1)
		}
		return
	}
	port := DEFAULT_PORT
	if value, found := os.lookup_env("PORT", context.temp_allocator); found {
		parsed, ok := strconv.parse_int(value, 10)
		if !ok || parsed < 0 || parsed > 65535 {
			fmt.eprintfln("invalid PORT: %q", value)
			os.exit(1)
		}
		port = parsed
	}
	err := http.serve({address = fmt.tprintf("127.0.0.1:%d", port), handler = demo,
	                   cert = env("TLS_CERT"), key = env("TLS_KEY")})
	fmt.eprintln("listen failed:", err)
	os.exit(1)
}
