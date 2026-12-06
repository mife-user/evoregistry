package config

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

type yamlLine struct {
	num    int
	indent int
	text   string
}

// ParseYAML 解析纯 Go 零外部依赖的 YAML 1.2 子集，支持映射、块/行内序列、行内映射、单双引号转义、块标量 (| / >) 与注释剥离。
func ParseYAML(input string) (any, error) {
	input = strings.TrimPrefix(input, "\xef\xbb\xbf")
	input = strings.ReplaceAll(input, "\r\n", "\n")
	rawLines := strings.Split(input, "\n")

	lines := make([]yamlLine, 0, len(rawLines))
	for idx, raw := range rawLines {
		lineNo := idx + 1
		indent := 0
		for indent < len(raw) {
			if raw[indent] == ' ' {
				indent++
			} else if raw[indent] == '\t' {
				return nil, fmt.Errorf("yaml line %d: tab indentation is not permitted", lineNo)
			} else {
				break
			}
		}
		trimmed := stripYAMLComment(raw[indent:])
		trimmed = strings.TrimRight(trimmed, " \t")
		if trimmed == "" {
			continue
		}
		if indent == 0 && (trimmed == "---" || trimmed == "...") {
			continue
		}
		lines = append(lines, yamlLine{
			num:    lineNo,
			indent: indent,
			text:   trimmed,
		})
	}
	if len(lines) == 0 {
		return map[string]any{}, nil
	}

	p := &yamlParser{
		rawLines: rawLines,
		lines:    lines,
	}
	val, err := p.parseNode(lines[0].indent)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		return nil, fmt.Errorf("yaml line %d: unexpected trailing indentation or content %q", cur.num, cur.text)
	}
	return val, nil
}

// ExpandEnvVars 递归替换结构化 YAML 数据中的 ${VAR} 与 ${VAR:-default} 环境变量占位符。
func ExpandEnvVars(v any) any {
	switch tv := v.(type) {
	case string:
		return ExpandEnvString(tv)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = ExpandEnvVars(item)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = ExpandEnvVars(val)
		}
		return out
	default:
		return v
	}
}

// ExpandEnvString 展开单个字符串中的 ${VAR} 与 ${VAR:-default} 占位符，并支持 $${VAR} 字面量转义。
func ExpandEnvString(s string) string {
	if !strings.Contains(s, "${") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if i+2 < len(s) && s[i] == '$' && s[i+1] == '$' && s[i+2] == '{' {
			b.WriteString("${")
			i += 3
			continue
		}
		if i+1 < len(s) && s[i] == '$' && s[i+1] == '{' {
			end := findEnvCloseBrace(s, i+2)
			if end > i+2 {
				expr := s[i+2 : end]
				name := expr
				defVal := ""
				hasDef := false
				if idx := strings.Index(expr, ":-"); idx >= 0 {
					name = expr[:idx]
					defVal = expr[idx+2:]
					hasDef = true
				}
				if isValidEnvIdent(name) {
					if val, ok := os.LookupEnv(name); ok && val != "" {
						b.WriteString(val)
					} else if hasDef {
						b.WriteString(defVal)
					}
					i = end + 1
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

func isValidEnvIdent(name string) bool {
	if len(name) == 0 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func findEnvCloseBrace(s string, start int) int {
	depth := 1
	for i := start; i < len(s); i++ {
		switch s[i] {
		case '{':
			depth++
		case '}':
			depth--
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

type yamlParser struct {
	rawLines []string
	lines    []yamlLine
	pos      int
}

func (p *yamlParser) parseNode(expectedIndent int) (any, error) {
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	cur := p.lines[p.pos]
	if cur.indent < expectedIndent {
		return nil, nil
	}
	if isSeqLine(cur.text) {
		return p.parseSequence(cur.indent)
	}
	if _, _, isMap := splitMappingKeyValue(cur.text); isMap {
		return p.parseMapping(cur.indent)
	}
	p.pos++
	return parseYAMLScalarOrFlow(cur.text, cur.num)
}

func (p *yamlParser) parseSequence(seqIndent int) ([]any, error) {
	out := make([]any, 0)
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.indent < seqIndent {
			break
		}
		if cur.indent > seqIndent {
			return nil, fmt.Errorf("yaml line %d: unexpected indentation %d (expected %d)", cur.num, cur.indent, seqIndent)
		}
		if !isSeqLine(cur.text) {
			break
		}
		rest := strings.TrimSpace(cur.text[1:])
		if rest == "" {
			p.pos++
			if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent {
				val, err := p.parseNode(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				out = append(out, val)
			} else {
				out = append(out, nil)
			}
			continue
		}
		// 检查是否为 `- key: value` 行内起头的映射项
		if key, valPart, isMap := splitMappingKeyValue(rest); isMap {
			itemIndent := cur.indent + 2
			// 计算实际 key 起始列（支持 `-   key:` 多空格对齐）
			afterDash := cur.text[1:]
			spacesAfterDash := len(afterDash) - len(strings.TrimLeft(afterDash, " "))
			if spacesAfterDash > 0 {
				itemIndent = cur.indent + 1 + spacesAfterDash
			}
			m := make(map[string]any)
			p.pos++
			if valPart == "" {
				if p.pos < len(p.lines) && (p.lines[p.pos].indent > itemIndent || (p.lines[p.pos].indent == itemIndent && isSeqLine(p.lines[p.pos].text))) {
					nested, err := p.parseNode(p.lines[p.pos].indent)
					if err != nil {
						return nil, err
					}
					m[key] = nested
				} else {
					m[key] = nil
				}
			} else if isBlockScalarHeader(valPart) {
				blockVal, err := p.parseBlockScalar(cur.num, itemIndent, valPart)
				if err != nil {
					return nil, err
				}
				m[key] = blockVal
			} else {
				v, err := parseYAMLScalarOrFlow(valPart, cur.num)
				if err != nil {
					return nil, err
				}
				m[key] = v
			}
			// 继续读取同一列表项下的其余同级映射键
			for p.pos < len(p.lines) {
				nxt := p.lines[p.pos]
				if nxt.indent < itemIndent {
					break
				}
				if nxt.indent > itemIndent {
					return nil, fmt.Errorf("yaml line %d: unexpected indentation inside sequence map", nxt.num)
				}
				if isSeqLine(nxt.text) {
					break
				}
				subMap, err := p.parseMapping(itemIndent)
				if err != nil {
					return nil, err
				}
				for k, v := range subMap {
					m[k] = v
				}
				break
			}
			out = append(out, m)
			continue
		}

		if isSeqLine(rest) {
			return nil, fmt.Errorf("yaml line %d: compact nested sequence `- -` is not supported", cur.num)
		}
		if isBlockScalarHeader(rest) {
			p.pos++
			blockVal, err := p.parseBlockScalar(cur.num, seqIndent, rest)
			if err != nil {
				return nil, err
			}
			out = append(out, blockVal)
			continue
		}
		p.pos++
		v, err := parseYAMLScalarOrFlow(rest, cur.num)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (p *yamlParser) parseMapping(mapIndent int) (map[string]any, error) {
	out := make(map[string]any)
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.indent < mapIndent {
			break
		}
		if cur.indent > mapIndent {
			return nil, fmt.Errorf("yaml line %d: unexpected indentation %d (expected %d)", cur.num, cur.indent, mapIndent)
		}
		if isSeqLine(cur.text) {
			break
		}
		key, valPart, isMap := splitMappingKeyValue(cur.text)
		if !isMap {
			return nil, fmt.Errorf("yaml line %d: expected key: value mapping entry, got %q", cur.num, cur.text)
		}
		p.pos++
		if valPart == "" {
			if p.pos < len(p.lines) && (p.lines[p.pos].indent > mapIndent || (p.lines[p.pos].indent == mapIndent && isSeqLine(p.lines[p.pos].text))) {
				val, err := p.parseNode(p.lines[p.pos].indent)
				if err != nil {
					return nil, err
				}
				out[key] = val
			} else {
				out[key] = nil
			}
			continue
		}
		if isBlockScalarHeader(valPart) {
			blockVal, err := p.parseBlockScalar(cur.num, mapIndent, valPart)
			if err != nil {
				return nil, err
			}
			out[key] = blockVal
			continue
		}
		val, err := parseYAMLScalarOrFlow(valPart, cur.num)
		if err != nil {
			return nil, err
		}
		out[key] = val
	}
	return out, nil
}

func (p *yamlParser) parseBlockScalar(headerLineNum, parentIndent int, header string) (string, error) {
	folded := strings.HasPrefix(header, ">")
	chomp := "clip"
	if strings.Contains(header, "-") {
		chomp = "strip"
	} else if strings.Contains(header, "+") {
		chomp = "keep"
	}

	var nextNonEmptyIdx int
	if p.pos < len(p.lines) {
		nextNonEmptyIdx = p.lines[p.pos].num - 1
	} else {
		return "", nil
	}
	if p.lines[p.pos].indent <= parentIndent {
		return "", nil
	}
	blockIndent := p.lines[p.pos].indent

	// 按 rawLines 收集属于块标量的连续行（保留空行并忽略首行内容之前的纯注释行）
	var rawBlockLines []string
	startRawIdx := headerLineNum // 1-based lineNum 即下一行 0-based index
	lastNonEmptyRawIdx := startRawIdx - 1
	for idx := startRawIdx; idx < len(p.rawLines); idx++ {
		raw := p.rawLines[idx]
		if idx < nextNonEmptyIdx {
			if strings.TrimSpace(raw) == "" {
				rawBlockLines = append(rawBlockLines, "")
			}
			continue
		}
		if strings.TrimSpace(raw) == "" {
			rawBlockLines = append(rawBlockLines, "")
			continue
		}
		ind := 0
		for ind < len(raw) && raw[ind] == ' ' {
			ind++
		}
		if ind < blockIndent {
			break
		}
		rawBlockLines = append(rawBlockLines, raw[blockIndent:])
		lastNonEmptyRawIdx = idx
	}

	// 推进 p.pos 跳过已被块标量消费的行
	for p.pos < len(p.lines) && p.lines[p.pos].num-1 <= lastNonEmptyRawIdx {
		p.pos++
	}

	// 处理末尾空行截断策略
	trailingEmpty := 0
	for i := len(rawBlockLines) - 1; i >= 0 && rawBlockLines[i] == ""; i-- {
		trailingEmpty++
	}
	contentLines := rawBlockLines[:len(rawBlockLines)-trailingEmpty]
	if len(contentLines) == 0 {
		if chomp == "keep" && trailingEmpty > 0 {
			return strings.Repeat("\n", trailingEmpty), nil
		}
		return "", nil
	}

	var body string
	if folded {
		var b strings.Builder
		for i, line := range contentLines {
			if i > 0 {
				if line == "" || contentLines[i-1] == "" {
					b.WriteByte('\n')
				} else {
					b.WriteByte(' ')
				}
			}
			b.WriteString(line)
		}
		body = b.String()
	} else {
		body = strings.Join(contentLines, "\n")
	}

	switch chomp {
	case "strip":
		return body, nil
	case "keep":
		return body + strings.Repeat("\n", trailingEmpty+1), nil
	default:
		return body + "\n", nil
	}
}

func isSeqLine(text string) bool {
	return text == "-" || strings.HasPrefix(text, "- ")
}

func isBlockScalarHeader(val string) bool {
	switch val {
	case "|", "|-", "|+", ">", ">-", ">+":
		return true
	default:
		return false
	}
}

func stripYAMLComment(s string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		if ch == '\'' {
			inSingle = true
			continue
		}
		if ch == '"' {
			inDouble = true
			continue
		}
		if ch == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return s[:i]
		}
	}
	return s
}

func splitMappingKeyValue(s string) (key, valPart string, ok bool) {
	return splitMappingKeyValueMode(s, false)
}

func splitMappingKeyValueMode(s string, allowTightColon bool) (key, valPart string, ok bool) {
	if s == "" {
		return "", "", false
	}
	// 带引号的键名
	if s[0] == '"' || s[0] == '\'' {
		quote := s[0]
		i := 1
		escaped := false
		closed := false
		for i < len(s) {
			ch := s[i]
			if quote == '"' {
				if escaped {
					escaped = false
					i++
					continue
				}
				if ch == '\\' {
					escaped = true
					i++
					continue
				}
			} else if ch == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				i += 2
				continue
			}
			if ch == quote {
				closed = true
				i++
				break
			}
			i++
		}
		if !closed {
			return "", "", false
		}
		decodedKey, err := parseQuotedString(s[:i], 0)
		if err != nil {
			return "", "", false
		}
		rest := strings.TrimLeft(s[i:], " ")
		if !strings.HasPrefix(rest, ":") {
			return "", "", false
		}
		after := rest[1:]
		if after == "" {
			return decodedKey, "", true
		}
		if !allowTightColon && after[0] != ' ' {
			return "", "", false
		}
		return decodedKey, strings.TrimSpace(after), true
	}

	// 普通未加引号键名（如 production/*: 或 http_url: https://...）
	if s[0] == '[' || s[0] == '{' {
		return "", "", false
	}
	for i := 0; i < len(s); i++ {
		if s[i] == ':' {
			if allowTightColon || i == len(s)-1 || s[i+1] == ' ' {
				k := strings.TrimSpace(s[:i])
				if k == "" {
					return "", "", false
				}
				return k, strings.TrimSpace(s[i+1:]), true
			}
		}
	}
	return "", "", false
}

func parseYAMLScalarOrFlow(raw string, lineNo int) (any, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if s[0] == '[' {
		return parseFlowArray(s, lineNo)
	}
	if s[0] == '{' {
		return parseFlowMap(s, lineNo)
	}
	if s[0] == '"' || s[0] == '\'' {
		return parseQuotedString(s, lineNo)
	}
	switch s {
	case "null", "Null", "NULL", "~":
		return nil, nil
	case "true", "True", "TRUE":
		return true, nil
	case "false", "False", "FALSE":
		return false, nil
	}
	if iv, err := strconv.ParseInt(s, 10, 64); err == nil {
		return iv, nil
	}
	if fv, err := strconv.ParseFloat(s, 64); err == nil && !math.IsNaN(fv) && !math.IsInf(fv, 0) {
		return fv, nil
	}
	return s, nil
}

func parseQuotedString(s string, lineNo int) (string, error) {
	if len(s) < 2 {
		return "", fmt.Errorf("yaml line %d: unterminated quoted string", lineNo)
	}
	quote := s[0]
	if quote == '\'' {
		if s[len(s)-1] != '\'' {
			return "", fmt.Errorf("yaml line %d: unterminated single-quoted string", lineNo)
		}
		inner := s[1 : len(s)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\'' {
				if i+1 < len(inner) && inner[i+1] == '\'' {
					b.WriteByte('\'')
					i++
					continue
				}
				return "", fmt.Errorf("yaml line %d: unescaped single quote in string", lineNo)
			}
			b.WriteByte(inner[i])
		}
		return b.String(), nil
	}
	if s[len(s)-1] != '"' {
		return "", fmt.Errorf("yaml line %d: unterminated double-quoted string", lineNo)
	}
	inner := s[1 : len(s)-1]
	var b strings.Builder
	b.Grow(len(inner))
	for i := 0; i < len(inner); i++ {
		if inner[i] == '"' {
			return "", fmt.Errorf("yaml line %d: unescaped double quote in string", lineNo)
		}
		if inner[i] != '\\' {
			b.WriteByte(inner[i])
			continue
		}
		if i+1 >= len(inner) {
			return "", fmt.Errorf("yaml line %d: trailing backslash in double-quoted string", lineNo)
		}
		i++
		switch inner[i] {
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 't':
			b.WriteByte('\t')
		case '\\':
			b.WriteByte('\\')
		case '"':
			b.WriteByte('"')
		case '/':
			b.WriteByte('/')
		case '0':
			b.WriteByte(0)
		case 'u':
			if i+4 >= len(inner) {
				return "", fmt.Errorf("yaml line %d: invalid \\u escape", lineNo)
			}
			code, err := strconv.ParseUint(inner[i+1:i+5], 16, 32)
			if err != nil {
				return "", fmt.Errorf("yaml line %d: invalid \\u hex %q", lineNo, inner[i+1:i+5])
			}
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], rune(code))
			b.Write(buf[:n])
			i += 4
		default:
			b.WriteByte(inner[i])
		}
	}
	return b.String(), nil
}

func parseFlowArray(s string, lineNo int) ([]any, error) {
	if len(s) < 2 || s[len(s)-1] != ']' {
		return nil, fmt.Errorf("yaml line %d: malformed flow array %q", lineNo, s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []any{}, nil
	}
	parts, err := splitFlowItems(inner, lineNo)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(parts))
	for _, p := range parts {
		v, err := parseYAMLScalarOrFlow(p, lineNo)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func parseFlowMap(s string, lineNo int) (map[string]any, error) {
	if len(s) < 2 || s[len(s)-1] != '}' {
		return nil, fmt.Errorf("yaml line %d: malformed flow map %q", lineNo, s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return map[string]any{}, nil
	}
	parts, err := splitFlowItems(inner, lineNo)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(parts))
	for _, p := range parts {
		k, vPart, ok := splitMappingKeyValueMode(p, true)
		if !ok {
			return nil, fmt.Errorf("yaml line %d: invalid flow map entry %q", lineNo, p)
		}
		v, err := parseYAMLScalarOrFlow(vPart, lineNo)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func splitFlowItems(s string, lineNo int) ([]string, error) {
	var parts []string
	depth := 0
	inSingle := false
	inDouble := false
	escaped := false
	start := 0

	for i := 0; i < len(s); i++ {
		ch := s[i]
		if inDouble {
			if escaped {
				escaped = false
				continue
			}
			if ch == '\\' {
				escaped = true
				continue
			}
			if ch == '"' {
				inDouble = false
			}
			continue
		}
		if inSingle {
			if ch == '\'' {
				if i+1 < len(s) && s[i+1] == '\'' {
					i++
					continue
				}
				inSingle = false
			}
			continue
		}
		switch ch {
		case '\'':
			inSingle = true
		case '"':
			inDouble = true
		case '[', '{':
			depth++
		case ']', '}':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("yaml line %d: unmatched closing bracket", lineNo)
			}
		case ',':
			if depth == 0 {
				part := strings.TrimSpace(s[start:i])
				if part == "" {
					return nil, fmt.Errorf("yaml line %d: empty flow element", lineNo)
				}
				parts = append(parts, part)
				start = i + 1
			}
		}
	}
	if inSingle || inDouble || depth != 0 {
		return nil, fmt.Errorf("yaml line %d: unclosed flow collection or string", lineNo)
	}
	tail := strings.TrimSpace(s[start:])
	if tail != "" {
		parts = append(parts, tail)
	}
	return parts, nil
}
