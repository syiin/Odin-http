#+test
package main

import "core:strconv"
import "core:strings"
import "core:testing"
import "core:time"

@(test)
head_response_has_get_metadata_without_content :: proc(t: ^testing.T) {
	response := make_response("200 OK", true, time.Time{})
	testing.expect_value(t, response, "HTTP/1.1 200 OK\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\n" +
		"Content-Type: text/plain; charset=utf-8\r\nContent-Length: 13\r\nConnection: close\r\n\r\n")
}

@(test)
hello_response_content_length_matches_body :: proc(t: ^testing.T) {
	response := make_response("200 OK", false, time.now())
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
