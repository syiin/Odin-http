#+test
package main

import "core:testing"

@(test)
greeting_is_hello_world :: proc(t: ^testing.T) {
	testing.expect_value(t, greeting(), "Hello, World!")
}
