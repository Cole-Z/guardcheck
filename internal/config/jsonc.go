package config

import (
	"bytes"
	"unicode"
)

// StripJSONC removes // line comments and /* */ block comments from JSONC,
// preserving content inside strings. Suitable for opencode.jsonc and similar.
func StripJSONC(data []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(data))
	inString := false
	escaped := false
	i := 0
	for i < len(data) {
		c := data[i]
		if inString {
			out.WriteByte(c)
			if escaped {
				escaped = false
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
			i++
			continue
		}
		// not in string
		if c == '"' {
			inString = true
			out.WriteByte(c)
			i++
			continue
		}
		// line comment
		if c == '/' && i+1 < len(data) && data[i+1] == '/' {
			i += 2
			for i < len(data) && data[i] != '\n' {
				i++
			}
			continue
		}
		// block comment
		if c == '/' && i+1 < len(data) && data[i+1] == '*' {
			i += 2
			for i+1 < len(data) && !(data[i] == '*' && data[i+1] == '/') {
				i++
			}
			if i+1 < len(data) {
				i += 2
			}
			// replace block comment with a space so tokens don't glue
			out.WriteByte(' ')
			continue
		}
		out.WriteByte(c)
		i++
	}
	return out.Bytes()
}

// TrimJSONCSpace is a small helper for tests.
func TrimJSONCSpace(b []byte) []byte {
	return bytes.TrimFunc(b, unicode.IsSpace)
}
