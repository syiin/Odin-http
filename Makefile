.PHONY: build run test test-unit test-e2e conformance

build:
	@mkdir -p build
	odin build . -out:build/odin-http

run: build
	./build/odin-http

test: test-unit test-e2e

test-unit:
	@mkdir -p build
	odin test . -out:build/unit-tests

test-e2e: build
	odin test tests -out:build/e2e-tests

conformance: build
	python3 tests/http11.py ./build/odin-http
