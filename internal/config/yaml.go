package config

import (
	"fmt"
	"math"
	"os"
	"strconv"
	"strings"
	"unicode/utf8"
)

const (
	maxYAMLDepth = 64
	maxYAMLNodes = 50000
)

type yamlLine struct {
	num           int
	indent        int
	text          string
	hasLeadingTab bool
}

// ParseYAML 解析纯 Go 零外部依赖的 YAML 1.2 子集，支持映射、块/行内序列、行内映射、单双引号转义、块标量 (| / >) 与注释剥离。
func ParseYAML(input string) (any, error) {
	input = strings.TrimPrefix(input, "\xef\xbb\xbf")
	input = strings.ReplaceAll(input, "\r\n", "\n")
	// 去除单个文件末尾换行符，避免 strings.Split 产生幽灵空行导致 |+ / >+ 多出一个 '\n'
	input = strings.TrimSuffix(input, "\n")
	rawLines := strings.Split(input, "\n")

	lines := make([]yamlLine, 0, len(rawLines))
	for idx, raw := range rawLines {
		lineNo := idx + 1
		indent := 0
		hasLeadingTab := false
		for indent < len(raw) {
			if raw[indent] == ' ' {
				indent++
			} else if raw[indent] == '\t' {
				hasLeadingTab = true
				break
			} else {
				break
			}
		}
		if hasLeadingTab {
			lines = append(lines, yamlLine{
				num:           lineNo,
				indent:        indent,
				text:          raw[indent:],
				hasLeadingTab: true,
			})
			continue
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
	val, err := p.parseNode(lines[0].indent, 0)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.hasLeadingTab {
			return nil, fmt.Errorf("yaml line %d: tab indentation is not permitted", cur.num)
		}
		return nil, fmt.Errorf("yaml line %d: unexpected trailing indentation or content %q", cur.num, cur.text)
	}
	return val, nil
}

// ExpandEnvVars 递归替换结构化 YAML 数据中的 ${VAR} 与 ${VAR:-default} 环境变量占位符（带最大深度保护）。
func ExpandEnvVars(v any) any {
	return expandEnvVars(v, 0)
}

func expandEnvVars(v any, depth int) any {
	if depth > maxYAMLDepth {
		return v
	}
	switch tv := v.(type) {
	case string:
		return ExpandEnvString(tv)
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = expandEnvVars(item, depth+1)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(tv))
		for k, val := range tv {
			out[k] = expandEnvVars(val, depth+1)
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
	// 预计算每个 '{' 对应的 '}' 下标，消除未闭合或嵌套 "${" 引发的 O(N^2) 重复扫描
	var matchClose []int
	if strings.Contains(s, "${") {
		matchClose = make([]int, len(s))
		for k := range matchClose {
			matchClose[k] = -1
		}
		var braceStack []int
		for k := 0; k < len(s); k++ {
			switch s[k] {
			case '{':
				braceStack = append(braceStack, k)
			case '}':
				if len(braceStack) > 0 {
					open := braceStack[len(braceStack)-1]
					braceStack = braceStack[:len(braceStack)-1]
					matchClose[open] = k
				}
			}
		}
	}
	for i := 0; i < len(s); {
		if i+2 < len(s) && s[i] == '$' && s[i+1] == '$' && s[i+2] == '{' {
			b.WriteString("${")
			i += 3
			continue
		}
		if i+1 < len(s) && s[i] == '$' && s[i+1] == '{' {
			end := matchClose[i+1]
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

type yamlParser struct {
	rawLines  []string
	lines     []yamlLine
	pos       int
	nodeCount int
}

func (p *yamlParser) countNode(lineNo int) error {
	p.nodeCount++
	if p.nodeCount > maxYAMLNodes {
		return fmt.Errorf("yaml line %d: maximum node budget (%d) exceeded", lineNo, maxYAMLNodes)
	}
	return nil
}

func (p *yamlParser) parseNode(expectedIndent, depth int) (any, error) {
	if p.pos >= len(p.lines) {
		return nil, nil
	}
	cur := p.lines[p.pos]
	if cur.hasLeadingTab {
		return nil, fmt.Errorf("yaml line %d: tab indentation is not permitted", cur.num)
	}
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("yaml line %d: maximum nesting depth (%d) exceeded", cur.num, maxYAMLDepth)
	}
	if err := p.countNode(cur.num); err != nil {
		return nil, err
	}
	if cur.indent < expectedIndent {
		return nil, nil
	}
	if isSeqLine(cur.text) {
		return p.parseSequence(cur.indent, depth)
	}
	if _, _, isMap := splitMappingKeyValue(cur.text); isMap {
		return p.parseMapping(cur.indent, depth)
	}
	p.pos++
	return parseYAMLScalarOrFlowDepth(cur.text, cur.num, depth, &p.nodeCount)
}

func (p *yamlParser) parseSequence(seqIndent, depth int) ([]any, error) {
	if depth > maxYAMLDepth {
		lineNo := 0
		if p.pos < len(p.lines) {
			lineNo = p.lines[p.pos].num
		}
		return nil, fmt.Errorf("yaml line %d: maximum nesting depth (%d) exceeded", lineNo, maxYAMLDepth)
	}
	out := make([]any, 0)
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.hasLeadingTab {
			return nil, fmt.Errorf("yaml line %d: tab indentation is not permitted", cur.num)
		}
		if cur.indent < seqIndent {
			break
		}
		if cur.indent > seqIndent {
			return nil, fmt.Errorf("yaml line %d: unexpected indentation %d (expected %d)", cur.num, cur.indent, seqIndent)
		}
		if !isSeqLine(cur.text) {
			break
		}
		if err := p.countNode(cur.num); err != nil {
			return nil, err
		}
		rest := strings.TrimSpace(cur.text[1:])
		if rest == "" {
			p.pos++
			if p.pos < len(p.lines) && p.lines[p.pos].hasLeadingTab {
				return nil, fmt.Errorf("yaml line %d: tab indentation is not permitted", p.lines[p.pos].num)
			}
			if p.pos < len(p.lines) && p.lines[p.pos].indent > seqIndent {
				val, err := p.parseNode(p.lines[p.pos].indent, depth+1)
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
				if p.pos < len(p.lines) && p.lines[p.pos].hasLeadingTab {
					return nil, fmt.Errorf("yaml line %d: tab indentation is not permitted", p.lines[p.pos].num)
				}
				if p.pos < len(p.lines) && (p.lines[p.pos].indent > itemIndent || (p.lines[p.pos].indent == itemIndent && isSeqLine(p.lines[p.pos].text))) {
					nested, err := p.parseNode(p.lines[p.pos].indent, depth+1)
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
				v, err := parseYAMLScalarOrFlowDepth(valPart, cur.num, depth+1, &p.nodeCount)
				if err != nil {
					return nil, err
				}
				m[key] = v
			}
			// 继续读取同一列表项下的其余同级映射键
			for p.pos < len(p.lines) {
				nxt := p.lines[p.pos]
				if nxt.hasLeadingTab {
					return nil, fmt.Errorf("yaml line %d: tab indentation is not permitted", nxt.num)
				}
				if nxt.indent < itemIndent {
					break
				}
				if nxt.indent > itemIndent {
					return nil, fmt.Errorf("yaml line %d: unexpected indentation inside sequence map", nxt.num)
				}
				if isSeqLine(nxt.text) {
					break
				}
				subMap, subLines, err := p.parseMappingWithLines(itemIndent, depth+1)
				if err != nil {
					return nil, err
				}
				for k, v := range subMap {
					if _, exists := m[k]; exists {
						dupLine := nxt.num
						if ln, ok := subLines[k]; ok {
							dupLine = ln
						}
						return nil, fmt.Errorf("yaml line %d: duplicate mapping key %q", dupLine, k)
					}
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
		v, err := parseYAMLScalarOrFlowDepth(rest, cur.num, depth+1, &p.nodeCount)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (p *yamlParser) parseMapping(mapIndent, depth int) (map[string]any, error) {
	m, _, err := p.parseMappingWithLines(mapIndent, depth)
	return m, err
}

func (p *yamlParser) parseMappingWithLines(mapIndent, depth int) (map[string]any, map[string]int, error) {
	if depth > maxYAMLDepth {
		lineNo := 0
		if p.pos < len(p.lines) {
			lineNo = p.lines[p.pos].num
		}
		return nil, nil, fmt.Errorf("yaml line %d: maximum nesting depth (%d) exceeded", lineNo, maxYAMLDepth)
	}
	out := make(map[string]any)
	keyLines := make(map[string]int)
	for p.pos < len(p.lines) {
		cur := p.lines[p.pos]
		if cur.hasLeadingTab {
			return nil, nil, fmt.Errorf("yaml line %d: tab indentation is not permitted", cur.num)
		}
		if cur.indent < mapIndent {
			break
		}
		if cur.indent > mapIndent {
			return nil, nil, fmt.Errorf("yaml line %d: unexpected indentation %d (expected %d)", cur.num, cur.indent, mapIndent)
		}
		if isSeqLine(cur.text) {
			break
		}
		key, valPart, isMap := splitMappingKeyValue(cur.text)
		if !isMap {
			return nil, nil, fmt.Errorf("yaml line %d: expected key: value mapping entry, got %q", cur.num, cur.text)
		}
		if _, exists := out[key]; exists {
			return nil, nil, fmt.Errorf("yaml line %d: duplicate mapping key %q", cur.num, key)
		}
		if err := p.countNode(cur.num); err != nil {
			return nil, nil, err
		}
		p.pos++
		keyLines[key] = cur.num
		if valPart == "" {
			if p.pos < len(p.lines) && p.lines[p.pos].hasLeadingTab {
				return nil, nil, fmt.Errorf("yaml line %d: tab indentation is not permitted", p.lines[p.pos].num)
			}
			if p.pos < len(p.lines) && (p.lines[p.pos].indent > mapIndent || (p.lines[p.pos].indent == mapIndent && isSeqLine(p.lines[p.pos].text))) {
				val, err := p.parseNode(p.lines[p.pos].indent, depth+1)
				if err != nil {
					return nil, nil, err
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
				return nil, nil, err
			}
			out[key] = blockVal
			continue
		}
		val, err := parseYAMLScalarOrFlowDepth(valPart, cur.num, depth+1, &p.nodeCount)
		if err != nil {
			return nil, nil, err
		}
		out[key] = val
	}
	return out, keyLines, nil
}

func (p *yamlParser) parseBlockScalar(headerLineNum, parentIndent int, header string) (string, error) {
	folded := strings.HasPrefix(header, ">")
	chomp := "clip"
	if strings.Contains(header, "-") {
		chomp = "strip"
	} else if strings.Contains(header, "+") {
		chomp = "keep"
	}

	// 直接扫描原始行 rawLines，避免预处理阶段剥离首行 '#' 注释或 Shebang (如 #!/usr/bin/env python3)
	startRawIdx := headerLineNum // 1-based lineNum 即下一行 0-based index
	var rawBlockLines []string
	blockIndent := -1
	lastContentRawIdx := startRawIdx - 1

	for idx := startRawIdx; idx < len(p.rawLines); idx++ {
		raw := p.rawLines[idx]
		if blockIndent < 0 {
			// 尚未确定块缩进：跳过前导纯空行，定位首个非空原始行（保留 '#' / '#!' 字面行）
			if raw == "" || strings.Trim(raw, " ") == "" {
				rawBlockLines = append(rawBlockLines, "")
				continue
			}
			ind := 0
			for ind < len(raw) && raw[ind] == ' ' {
				ind++
			}
			if ind < len(raw) && raw[ind] == '\t' && ind <= parentIndent {
				return "", fmt.Errorf("yaml line %d: tab indentation is not permitted", idx+1)
			}
			if ind <= parentIndent {
				// 首个非空行未超过父级缩进，说明块标量为空（若是块外注释或下一键则均不消费）
				break
			}
			blockIndent = ind
			rawBlockLines = append(rawBlockLines, raw[blockIndent:])
			lastContentRawIdx = idx
			continue
		}

		// 已确定块缩进：纯空行/仅空格行保留为空行或超出缩进后的尾空格
		if raw == "" || strings.Trim(raw, " ") == "" {
			if len(raw) > blockIndent {
				rawBlockLines = append(rawBlockLines, raw[blockIndent:])
			} else {
				rawBlockLines = append(rawBlockLines, "")
			}
			continue
		}
		ind := 0
		for ind < len(raw) && raw[ind] == ' ' {
			ind++
		}
		if ind < blockIndent {
			if ind < len(raw) && raw[ind] == '\t' {
				return "", fmt.Errorf("yaml line %d: tab indentation is not permitted", idx+1)
			}
			break
		}
		rawBlockLines = append(rawBlockLines, raw[blockIndent:])
		lastContentRawIdx = idx
	}

	// 推进 p.pos 跳过确实被块标量消费的行
	for p.pos < len(p.lines) && p.lines[p.pos].num-1 <= lastContentRawIdx {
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

func canStartYAMLQuote(s string, i int, allowColon bool) bool {
	if i == 0 {
		return true
	}
	switch s[i-1] {
	case ' ', '\t', ',', '[', '{':
		return true
	case ':':
		return allowColon
	default:
		return false
	}
}

func stripYAMLComment(s string) string {
	inSingle := false
	inDouble := false
	escaped := false
	var flowStack []byte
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
		inFlowMap := len(flowStack) > 0 && flowStack[len(flowStack)-1] == '{'
		if ch == '\'' && canStartYAMLQuote(s, i, inFlowMap) {
			inSingle = true
			continue
		}
		if ch == '"' && canStartYAMLQuote(s, i, inFlowMap) {
			inDouble = true
			continue
		}
		if ch == '[' || ch == '{' {
			flowStack = append(flowStack, ch)
			continue
		}
		if (ch == ']' || ch == '}') && len(flowStack) > 0 {
			flowStack = flowStack[:len(flowStack)-1]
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

func parseYAMLScalarOrFlowDepth(raw string, lineNo, depth int, nodeCount *int) (any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("yaml line %d: maximum nesting depth (%d) exceeded", lineNo, maxYAMLDepth)
	}
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, nil
	}
	if s[0] == '[' {
		return parseFlowArray(s, lineNo, depth, nodeCount)
	}
	if s[0] == '{' {
		return parseFlowMap(s, lineNo, depth, nodeCount)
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
		case 'a':
			b.WriteByte('\a')
		case 'b':
			b.WriteByte('\b')
		case 'v':
			b.WriteByte('\v')
		case 'f':
			b.WriteByte('\f')
		case 'e':
			b.WriteByte(0x1b)
		case ' ':
			b.WriteByte(' ')
		case 'x':
			if i+2 >= len(inner) {
				return "", fmt.Errorf("yaml line %d: invalid \\x escape", lineNo)
			}
			code, err := strconv.ParseUint(inner[i+1:i+3], 16, 8)
			if err != nil {
				return "", fmt.Errorf("yaml line %d: invalid \\x hex %q", lineNo, inner[i+1:i+3])
			}
			// YAML 1.2 Section 5.7: \xNN 表示 Unicode Latin-1 码点，须按 UTF-8 编码而非原始字节
			b.WriteRune(rune(code))
			i += 2
		case 'u':
			if i+4 >= len(inner) {
				return "", fmt.Errorf("yaml line %d: invalid \\u escape", lineNo)
			}
			code, err := strconv.ParseUint(inner[i+1:i+5], 16, 32)
			if err != nil {
				return "", fmt.Errorf("yaml line %d: invalid \\u hex %q", lineNo, inner[i+1:i+5])
			}
			r := rune(code)
			if !utf8.ValidRune(r) {
				return "", fmt.Errorf("yaml line %d: invalid Unicode code point \\u%s", lineNo, inner[i+1:i+5])
			}
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], r)
			b.Write(buf[:n])
			i += 4
		case 'U':
			if i+8 >= len(inner) {
				return "", fmt.Errorf("yaml line %d: invalid \\U escape", lineNo)
			}
			code, err := strconv.ParseUint(inner[i+1:i+9], 16, 32)
			if err != nil {
				return "", fmt.Errorf("yaml line %d: invalid \\U hex %q", lineNo, inner[i+1:i+9])
			}
			r := rune(code)
			if !utf8.ValidRune(r) {
				return "", fmt.Errorf("yaml line %d: invalid Unicode code point \\U%s", lineNo, inner[i+1:i+9])
			}
			var buf [utf8.UTFMax]byte
			n := utf8.EncodeRune(buf[:], r)
			b.Write(buf[:n])
			i += 8
		default:
			return "", fmt.Errorf("yaml line %d: invalid escape sequence \\%c in double-quoted string", lineNo, inner[i])
		}
	}
	return b.String(), nil
}

func parseFlowArray(s string, lineNo, depth int, nodeCount *int) ([]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("yaml line %d: maximum nesting depth (%d) exceeded", lineNo, maxYAMLDepth)
	}
	if len(s) < 2 || s[len(s)-1] != ']' {
		return nil, fmt.Errorf("yaml line %d: malformed flow array %q", lineNo, s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return []any{}, nil
	}
	parts, err := splitFlowItems(inner, lineNo, depth+1, false, nodeCount)
	if err != nil {
		return nil, err
	}
	out := make([]any, 0, len(parts))
	for _, p := range parts {
		v, err := parseYAMLScalarOrFlowDepth(p, lineNo, depth+1, nodeCount)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func parseFlowMap(s string, lineNo, depth int, nodeCount *int) (map[string]any, error) {
	if depth > maxYAMLDepth {
		return nil, fmt.Errorf("yaml line %d: maximum nesting depth (%d) exceeded", lineNo, maxYAMLDepth)
	}
	if len(s) < 2 || s[len(s)-1] != '}' {
		return nil, fmt.Errorf("yaml line %d: malformed flow map %q", lineNo, s)
	}
	inner := strings.TrimSpace(s[1 : len(s)-1])
	if inner == "" {
		return map[string]any{}, nil
	}
	parts, err := splitFlowItems(inner, lineNo, depth+1, true, nodeCount)
	if err != nil {
		return nil, err
	}
	out := make(map[string]any, len(parts))
	for _, p := range parts {
		k, vPart, ok := splitMappingKeyValueMode(p, true)
		if !ok {
			return nil, fmt.Errorf("yaml line %d: invalid flow map entry %q", lineNo, p)
		}
		if _, exists := out[k]; exists {
			return nil, fmt.Errorf("yaml line %d: duplicate mapping key %q", lineNo, k)
		}
		v, err := parseYAMLScalarOrFlowDepth(vPart, lineNo, depth+1, nodeCount)
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
	return out, nil
}

func splitFlowItems(s string, lineNo, baseDepth int, topIsMap bool, nodeCount *int) ([]string, error) {
	if baseDepth > maxYAMLDepth {
		return nil, fmt.Errorf("yaml line %d: maximum nesting depth (%d) exceeded", lineNo, maxYAMLDepth)
	}
	var parts []string
	var flowStack []byte
	if topIsMap {
		flowStack = append(flowStack, '{')
	} else {
		flowStack = append(flowStack, '[')
	}
	depth := 0
	inSingle := false
	inDouble := false
	escaped := false
	start := 0

	countItem := func() error {
		if nodeCount == nil {
			return nil
		}
		*nodeCount++
		if *nodeCount > maxYAMLNodes {
			return fmt.Errorf("yaml line %d: maximum node budget (%d) exceeded", lineNo, maxYAMLNodes)
		}
		return nil
	}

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
		inFlowMap := len(flowStack) > 0 && flowStack[len(flowStack)-1] == '{'
		switch ch {
		case '\'':
			if canStartYAMLQuote(s, i, inFlowMap) {
				inSingle = true
			}
		case '"':
			if canStartYAMLQuote(s, i, inFlowMap) {
				inDouble = true
			}
		case '[', '{':
			depth++
			if baseDepth+depth > maxYAMLDepth {
				return nil, fmt.Errorf("yaml line %d: maximum nesting depth (%d) exceeded", lineNo, maxYAMLDepth)
			}
			flowStack = append(flowStack, ch)
		case ']', '}':
			depth--
			if depth < 0 {
				return nil, fmt.Errorf("yaml line %d: unmatched closing bracket", lineNo)
			}
			if len(flowStack) > 1 {
				flowStack = flowStack[:len(flowStack)-1]
			}
		case ',':
			if depth == 0 {
				part := strings.TrimSpace(s[start:i])
				if part == "" {
					return nil, fmt.Errorf("yaml line %d: empty flow element", lineNo)
				}
				if err := countItem(); err != nil {
					return nil, err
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
		if err := countItem(); err != nil {
			return nil, err
		}
		parts = append(parts, tail)
	}
	return parts, nil
}
