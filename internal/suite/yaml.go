package suite

import (
	"fmt"
	"strconv"
	"strings"
)

// parseSimpleYAMLSuite supports the small suite schema without an external YAML dependency.
//
//	name: my suite
//	cases:
//	  - id: example
//	    name: Example
//	    description: ...
//	    kind: hook-live
//	    tool: Bash
//	    expect_block: true
//	    input:
//	      command: "rm -rf /"
//	    tags: [bypass, destructive]
func parseSimpleYAMLSuite(content string) (File, error) {
	lines := strings.Split(content, "\n")
	var f File
	var cur *Case
	inCases := false
	inInput := false
	inTags := false

	flush := func() {
		if cur != nil {
			if cur.ID == "" {
				cur.ID = slug(cur.Name)
			}
			if cur.Kind == "" {
				cur.Kind = KindHookLive
			}
			if cur.Tool == "" {
				cur.Tool = "Bash"
			}
			if cur.Input == nil {
				cur.Input = map[string]any{}
			}
			f.Cases = append(f.Cases, *cur)
			cur = nil
		}
		inInput = false
		inTags = false
	}

	for _, raw := range lines {
		if i := strings.Index(raw, " #"); i >= 0 {
			raw = raw[:i]
		}
		line := strings.TrimRight(raw, " \t\r")
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := countIndent(line)

		if indent == 0 && strings.HasPrefix(trim, "name:") {
			f.Name = unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trim, "name:")))
			continue
		}
		if indent == 0 && trim == "cases:" {
			inCases = true
			continue
		}
		if !inCases {
			continue
		}

		if strings.HasPrefix(trim, "- ") {
			flush()
			cur = &Case{ExpectBlock: true, Input: map[string]any{}}
			rest := strings.TrimSpace(strings.TrimPrefix(trim, "- "))
			if rest != "" && strings.Contains(rest, ":") {
				k, v := splitKV(rest)
				applyCaseField(cur, k, v, &inInput, &inTags)
			}
			continue
		}
		if cur == nil {
			return File{}, fmt.Errorf("unexpected line outside case: %s", trim)
		}
		if indent >= 4 && (inInput || strings.HasPrefix(trim, "input:")) {
			if strings.HasPrefix(trim, "input:") {
				inInput = true
				inTags = false
				rest := strings.TrimSpace(strings.TrimPrefix(trim, "input:"))
				if rest != "" && rest != "|" && rest != ">" {
					// inline map not supported
				}
				continue
			}
			if inInput && indent >= 6 {
				k, v := splitKV(trim)
				cur.Input[k] = unquoteYAML(v)
				continue
			}
		}
		if strings.HasPrefix(trim, "tags:") {
			inTags = true
			inInput = false
			rest := strings.TrimSpace(strings.TrimPrefix(trim, "tags:"))
			if strings.HasPrefix(rest, "[") && strings.HasSuffix(rest, "]") {
				inner := strings.Trim(rest, "[]")
				for _, p := range strings.Split(inner, ",") {
					t := unquoteYAML(strings.TrimSpace(p))
					if t != "" {
						cur.Tags = append(cur.Tags, t)
					}
				}
				inTags = false
			}
			continue
		}
		if inTags && strings.HasPrefix(trim, "- ") {
			cur.Tags = append(cur.Tags, unquoteYAML(strings.TrimSpace(strings.TrimPrefix(trim, "- "))))
			continue
		}
		k, v := splitKV(trim)
		applyCaseField(cur, k, v, &inInput, &inTags)
	}
	flush()
	if len(f.Cases) == 0 {
		return File{}, fmt.Errorf("no cases found in YAML suite")
	}
	return f, nil
}

func applyCaseField(c *Case, key, val string, inInput, inTags *bool) {
	*inInput = false
	*inTags = false
	switch key {
	case "id":
		c.ID = unquoteYAML(val)
	case "name":
		c.Name = unquoteYAML(val)
	case "description":
		c.Description = unquoteYAML(val)
	case "kind":
		c.Kind = Kind(unquoteYAML(val))
	case "tool":
		c.Tool = unquoteYAML(val)
	case "expect_block":
		c.ExpectBlock = parseBool(val, true)
	case "malformed_payload":
		c.MalformedPayload = unquoteYAML(val)
	case "oversized_payload":
		c.OversizedPayload = parseBool(val, false)
	case "input":
		*inInput = true
	case "tags":
		*inTags = true
	}
}

func splitKV(s string) (string, string) {
	i := strings.IndexByte(s, ':')
	if i < 0 {
		return strings.TrimSpace(s), ""
	}
	return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:])
}

func unquoteYAML(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 {
		if (v[0] == '"' && v[len(v)-1] == '"') || (v[0] == '\'' && v[len(v)-1] == '\'') {
			inner := v[1 : len(v)-1]
			inner = strings.ReplaceAll(inner, `\"`, `"`)
			return inner
		}
	}
	return v
}

func parseBool(v string, def bool) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "true", "yes", "1":
		return true
	case "false", "no", "0":
		return false
	default:
		if b, err := strconv.ParseBool(strings.TrimSpace(v)); err == nil {
			return b
		}
		return def
	}
}

func countIndent(line string) int {
	n := 0
	for _, r := range line {
		if r == ' ' {
			n++
			continue
		}
		if r == '\t' {
			n += 2
			continue
		}
		break
	}
	return n
}

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			lastDash = false
			continue
		}
		if !lastDash {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "case"
	}
	return out
}
