#+test
package tests

import "core:os"
import "core:testing"

// Builds the real binary and checks what it prints. Run from the repository root.
@(test)
binary_prints_hello_world :: proc(t: ^testing.T) {
	build_state, build_out, build_err, build_error := os.process_exec(
		{command = {"odin", "build", ".", "-out:build/odin-http"}},
		context.allocator,
	)
	defer delete(build_out)
	defer delete(build_err)
	if !testing.expect_value(t, build_error, nil) ||
	   !testing.expectf(t, build_state.exit_code == 0, "build failed: %s", build_err) {
		return
	}

	run_state, stdout, stderr, run_error := os.process_exec(
		{command = {"build/odin-http"}},
		context.allocator,
	)
	defer delete(stdout)
	defer delete(stderr)
	if !testing.expect_value(t, run_error, nil) {
		return
	}

	testing.expect_value(t, run_state.exit_code, 0)
	testing.expect_value(t, string(stdout), "Hello, World!\n")
	testing.expect_value(t, string(stderr), "")
}
