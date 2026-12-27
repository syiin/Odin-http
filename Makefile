.PHONY: build run test test-unit test-e2e conformance interop check-deps

ifeq ($(shell pkg-config --exists 'openssl >= 3.5' && echo yes),)
SSL_LIB := $(HOME)/.local/share/odin-http/openssl-3.5.10/lib
export PKG_CONFIG_PATH := $(SSL_LIB)/pkgconfig:$(PKG_CONFIG_PATH)
SSL_FLAGS := -extra-linker-flags:"-L$(SSL_LIB) -Wl,-rpath,$(SSL_LIB)"
endif

build: check-deps
	@mkdir -p build
	odin build . -out:build/odin-http $(SSL_FLAGS)

check-deps:
	@pkg-config --print-errors --exists 'openssl >= 3.5' libnghttp2 libnghttp3

run: build
	./build/odin-http

test: test-unit test-e2e

test-unit: check-deps
	@mkdir -p build
	odin test . -out:build/unit-tests $(SSL_FLAGS)

test-e2e: build
	odin test tests -out:build/e2e-tests $(SSL_FLAGS)

conformance: build
	python3 tests/http11.py ./build/odin-http

interop: build
	PYTHONDONTWRITEBYTECODE=1 uv run tests/interop.py
