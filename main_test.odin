#+test
package main

import "core:testing"
import "http"

@(test)
demo_routes_binary_posts_only_to_echo :: proc(t: ^testing.T) {
	data := [?]byte{0, 255, 1, 0}
	post := http.Request{method = "POST", target = "http://localhost/echo?x=1", body = data[:]}
	response := demo(post)
	testing.expect_value(t, response.status, 200)
	testing.expect_value(t, string(response.body), "\x00\xff\x01\x00")
	testing.expect_value(t, http.header(response.headers, "content-type"), "application/octet-stream")
	post.target = "/other/echo"
	testing.expect_value(t, demo(post).status, 405)
}

@(test)
head_selects_the_same_representation_as_get :: proc(t: ^testing.T) {
	get := demo({method = "GET", target = "/"})
	head := demo({method = "HEAD", target = "/"})
	testing.expect_value(t, string(get.body), "Hello, World!")
	testing.expect_value(t, string(head.body), string(get.body))
	testing.expect_value(t, http.header(head.headers, "ETag"), http.header(get.headers, "etag"))
}
