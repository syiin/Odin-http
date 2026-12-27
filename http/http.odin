package http

import "core:strings"

MAX_BODY :: 16 << 20
Version :: enum int {
	Auto,
	HTTP1,
	HTTP2,
	HTTP3,
}
Header :: struct {
	name, value: string,
}

Request :: struct {
	method, target: string,
	headers:        []Header,
	body:           []byte,
	version:        Version,
}

Response :: struct {
	status:         int,
	headers:        []Header,
	body:           []byte,
	version:        Version,
	chunked:        b64,
	representation: b64, // Evaluate preconditions and ranges on GET/HEAD.
}

Handler :: proc(request: Request) -> Response
Server :: struct {
	address, cert, key: string,
	handler:            Handler,
}
Client :: distinct uintptr

header :: proc(headers: []Header, name: string) -> string {
	for field in headers {
		if strings.equal_fold(field.name, name) { return field.value }
	}
	return ""
}
