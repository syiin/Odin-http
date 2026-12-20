#+test
package main

import "core:strconv"
import "core:strings"
import "core:testing"

@(test)
request_head_is_complete_only_after_empty_line :: proc(t: ^testing.T) {
	testing.expect(t, !request_head_complete(transmute([]byte)string("")))
	testing.expect(t, !request_head_complete(transmute([]byte)string("GET / HTTP/1.1\r\nHost: a\r\n")))
	testing.expect(t, !request_head_complete(transmute([]byte)string("GET / HTTP/1.1\r\nHost: a\r\n\r")))
	testing.expect(t, request_head_complete(transmute([]byte)string("GET / HTTP/1.1\r\nHost: a\r\n\r\n")))
	testing.expect(t, request_head_complete(transmute([]byte)string("GET / HTTP/1.1\r\n\r\nbody")))
}

@(test)
hello_response_content_length_matches_body :: proc(t: ^testing.T) {
	response := HELLO_RESPONSE
	head_end := strings.index(response, "\r\n\r\n")
	if !testing.expect(t, head_end >= 0, "response must have an empty line after the head") {
		return
	}
	head, body := response[:head_end], response[head_end + 4:]

	_, found, length_and_rest := strings.partition(head, "Content-Length: ")
	if !testing.expect(t, found != "", "response must have a Content-Length header") {
		return
	}
	length, _, _ := strings.partition(length_and_rest, "\r\n")
	testing.expect_value(t, strconv.parse_int(length) or_else -1, len(body))
}
