package main

import "core:fmt"

greeting :: proc() -> string {
	return "Hello, World!"
}

main :: proc() {
	fmt.println(greeting())
}
