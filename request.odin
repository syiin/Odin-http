package main

import "core:net"
import "core:strings"

BAD_REQUEST :: "400 Bad Request"
TOO_LARGE :: "413 Content Too Large"
FIELDS_TOO_LARGE :: "431 Request Header Fields Too Large"
NOT_IMPLEMENTED :: "501 Not Implemented"
OWS :: " \t"

Request :: struct {
	head, options, http10: bool,
	expect_continue, chunked: bool,
	length: int,
}

digit :: proc(c: byte) -> int {
	switch c {
	case '0'..='9': return int(c-'0')
	case 'A'..='F': return int(c-'A')+10
	case 'a'..='f': return int(c-'a')+10
	}
	return -1
}

// RFC 9110 section 8.6 and RFC 9112 section 7.1 allow arbitrarily
// many digits. Check the magnitude before multiplying.
size :: proc(s: string, base: int) -> (int, string) {
	if s == "" { return 0, BAD_REQUEST }
	n := 0
	for i in 0..<len(s) {
		d := digit(s[i])
		if d < 0 || d >= base { return 0, BAD_REQUEST }
		if n > (max(int)-d)/base { return 0, TOO_LARGE }
		n = n*base + d
	}
	return n, ""
}

alnum :: proc(c: byte) -> bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9'
}

token_length :: proc(s: string) -> int {
	for i in 0..<len(s) {
		if !alnum(s[i]) && strings.index_byte("!#$%&'*+-.^_`|~", s[i]) < 0 { return i }
	}
	return len(s)
}

valid_uri_chars :: proc(s, extra: string) -> bool {
	for i := 0; i < len(s); i += 1 {
		c := s[i]
		if alnum(c) || strings.index_byte("-._~!$&'()*+;=", c) >= 0 || strings.index_byte(extra, c) >= 0 { continue }
		if c != '%' || i+2 >= len(s) || digit(s[i+1]) < 0 || digit(s[i+2]) < 0 { return false }
		i += 2
	}
	return true
}

valid_authority :: proc(s: string, require_port := false) -> bool {
	if s == "" { return false }
	port: string
	if s[0] == '[' {
		end := strings.index_byte(s, ']')
		if end < 2 { return false }
		literal := s[1:end]
		if literal[0] == 'v' || literal[0] == 'V' {
			version, _, addr := strings.partition(literal[1:], ".")
			if version == "" || addr == "" || strings.contains(addr, "%") || !valid_uri_chars(addr, ":,") { return false }
			for i in 0..<len(version) { if digit(version[i]) < 0 { return false } }
		} else if _, ok := net.parse_ip6_address(literal); !ok {
			return false
		}
		if end+1 == len(s) { return !require_port }
		if s[end+1] != ':' { return false }
		port = s[end+2:]
	} else {
		host, sep, rest := strings.partition(s, ":")
		if host == "" || !valid_uri_chars(host, "") { return false }
		if sep == "" { return !require_port }
		port = rest
	}
	n, err := size(port, 10)
	return err == "" && n <= 65535
}

valid_target :: proc(method, target: string) -> bool {
	if method == "CONNECT" { return valid_authority(target, true) }
	if target == "*" { return method == "OPTIONS" }
	if target == "" { return false }
	path := target
	if target[0] != '/' {
		scheme, _, rest := strings.partition(target, "://")
		if !strings.equal_fold(scheme, "http") && !strings.equal_fold(scheme, "https") { return false }
		end := strings.index_any(rest, "/?")
		if end < 0 { end = len(rest) }
		if !valid_authority(rest[:end]) { return false }
		path = rest[end:]
	}
	return valid_uri_chars(path, ":@,/?")
}

parse_field :: proc(line: string) -> (string, string, bool) {
	name, sep, value := strings.partition(line, ":")
	if sep == "" || name == "" || token_length(name) != len(name) { return "", "", false }
	for i in 0..<len(value) {
		c := value[i]
		if c < 32 && c != '\t' || c == 127 { return "", "", false }
	}
	return name, strings.trim(value, OWS), true
}

read_head :: proc(r: ^Reader, req: ^Request) -> string {
	remaining := MAX_REQUEST_HEAD
	line, err := read_line(r, remaining, "414 URI Too Long")
	if err != "" { return err }
	if line == "" {
		remaining -= 2
		line, err = read_line(r, remaining, "414 URI Too Long")
		if err != "" { return err }
	}
	remaining -= len(line)+2
	method, _, rest := strings.partition(line, " ")
	target, _, version := strings.partition(rest, " ")
	if method == "" || token_length(method) != len(method) || !valid_target(method, target) { return BAD_REQUEST }
	if len(version) != 8 || version[:5] != "HTTP/" || version[6] != '.' ||
	   version[5] < '0' || version[5] > '9' || version[7] < '0' || version[7] > '9' { return BAD_REQUEST }
	if version[5] != '1' { return "505 HTTP Version Not Supported" }
	req.http10 = version == "HTTP/1.0"
	status := ""
	switch method {
	case "GET":
	case "HEAD": req.head = true
	case "OPTIONS": req.options = true
	case "PUT", "DELETE", "POST", "TRACE", "CONNECT", "PATCH": status = "405 Method Not Allowed"
	case: status = NOT_IMPLEMENTED
	}

	host, length, transfer, unsupported, expectation_failed := false, false, false, false, false
	if_match_failed, not_modified := false, false
	for {
		field, failure := read_line(r, remaining, FIELDS_TOO_LARGE)
		if failure != "" { return failure }
		if field == "" { break }
		remaining -= len(field)+2
		name, value, ok := parse_field(field)
		if !ok { return BAD_REQUEST }
		switch {
		case strings.equal_fold(name, "Host"):
			if host || !valid_authority(value) { return BAD_REQUEST }
			host = true
		case strings.equal_fold(name, "Content-Length"):
			if transfer { return BAD_REQUEST }
			for {
				item, comma, tail := strings.partition(value, ",")
				n, problem := size(strings.trim(item, OWS), 10)
				if problem != "" { return problem }
				if length && n != req.length { return BAD_REQUEST }
				length, req.length = true, n
				if comma == "" { break }
				value = tail
			}
		case strings.equal_fold(name, "Transfer-Encoding"):
			if length || req.http10 { return BAD_REQUEST }
			transfer = true
			for value != "" {
				value = strings.trim_left(value, ", \t")
				if value == "" { break }
				n := token_length(value)
				if n == 0 || req.chunked { return BAD_REQUEST }
				req.chunked = strings.equal_fold(value[:n], "chunked")
				unsupported = unsupported || !req.chunked
				value = strings.trim_left(value[n:], OWS)
				if !req.chunked && !parameters(&value, true) { return BAD_REQUEST }
				if value != "" && value[0] != ',' { return BAD_REQUEST }
			}
		case strings.equal_fold(name, "Expect"):
			for {
				item, comma, tail := strings.partition(value, ",")
				if strings.equal_fold(strings.trim(item, OWS), "100-continue") { req.expect_continue = true }
				else { expectation_failed = true }
				if comma == "" { break }
				value = tail
			}
		case strings.equal_fold(name, "If-Match"): if_match_failed = value != "*"
		case strings.equal_fold(name, "If-None-Match"): not_modified = value == "*"
		}
	}
	if !host && !req.http10 || transfer && !req.chunked { return BAD_REQUEST }
	if unsupported { return NOT_IMPLEMENTED }
	if expectation_failed { return "417 Expectation Failed" }
	if status != "" { return status }
	// This representation exists but has no entity tag or modification time.
	if !req.options {
		if if_match_failed { return "412 Precondition Failed" }
		if not_modified { return "304 Not Modified" }
	}
	return ""
}

// Transfer parameters require a value. Chunk extensions may omit it.
parameters :: proc(input: ^string, required: bool) -> bool {
	s := input^
	for len(s) > 0 && s[0] == ';' {
		s = strings.trim_left(s[1:], OWS)
		n := token_length(s)
		if n == 0 { return false }
		s = strings.trim_left(s[n:], OWS)
		if s == "" || s[0] != '=' {
			if required { return false }
			continue
		}
		s = strings.trim_left(s[1:], OWS)
		if s == "" { return false }
		if s[0] == '"' {
			i := 1
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' { i += 1 }
				if i >= len(s) || s[i] < 32 && s[i] != '\t' || s[i] == 127 { return false }
				i += 1
			}
			if i == len(s) { return false }
			s = s[i+1:]
		} else {
			n = token_length(s)
			if n == 0 { return false }
			s = s[n:]
		}
		s = strings.trim_left(s, OWS)
	}
	input^ = s
	return true
}

read_chunks :: proc(r: ^Reader) -> string {
	for {
		line, err := read_line(r, MAX_REQUEST_HEAD, TOO_LARGE)
		if err != "" { return err }
		hex, _, _ := strings.partition(line, ";")
		n, failure := size(strings.trim_right(hex, OWS), 16)
		if failure != "" { return failure }
		ext := line[len(hex):]
		if !parameters(&ext, false) || ext != "" { return BAD_REQUEST }
		if n == 0 { break }
		if problem := discard(r, n); problem != "" { return problem }
		_, err = read_line(r, 2, BAD_REQUEST)
		if err != "" { return err }
	}
	// Discard trailers; they cannot change routing or message framing.
	remaining := MAX_REQUEST_HEAD
	for {
		line, err := read_line(r, remaining, FIELDS_TOO_LARGE)
		if err != "" || line == "" { return err }
		if _, _, ok := parse_field(line); !ok { return BAD_REQUEST }
		remaining -= len(line)+2
	}
}
