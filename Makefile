.PHONY: build run test test-unit test-e2e

build:
	@mkdir -p build
	odin build . -out:build/odin-http

run: build
	./build/odin-http

test: test-unit test-e2e

test-unit:
	@mkdir -p build
	odin test . -out:build/unit-tests

test-e2e:
	@mkdir -p build
	odin test tests -out:build/e2e-tests
