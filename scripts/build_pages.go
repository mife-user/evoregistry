//go:build ignore

// Zero-dependency static documentation portal generator for EvoRegistry GitHub Pages.
//
// Usage:
//
//	go run ./scripts/build_pages.go -out _site
//
// Output:
//   - <out>/index.html  (self-contained single-file HTML portal with embedded SVGs & docs JSON)
//   - <out>/assets/*    (copied SVG brand/architecture assets)
//   - <out>/.nojekyll   (disables Jekyll processing on GitHub Pages)
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type docEntry struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Category string `json:"category"`
	Lang     string `json:"lang"`
	Source   string `json:"source"`
	HTML     string `json:"html"`
	Plain    string `json:"plain"`
}

type docSpec struct {
	ID       string
	Title    string
	Category string
	Lang     string
	Path     string
}

var specs = []docSpec{
	// Overview
	{ID: "readme-en", Title: "Overview (English)", Category: "overview", Lang: "en", Path: "README.md"},
	{ID: "readme-zh", Title: "项目总览（简体中文）", Category: "overview", Lang: "zh", Path: "README.zh-CN.md"},
	{ID: "readme-ja", Title: "概要（日本語）", Category: "overview", Lang: "ja", Path: "README.ja.md"},

	// English Manual
	{ID: "manual-en-start", Title: "Getting Started", Category: "manual-en", Lang: "en", Path: "docs/manual/en/getting-started.md"},
	{ID: "manual-en-cli", Title: "CLI Flags & Config", Category: "manual-en", Lang: "en", Path: "docs/manual/en/cli-and-config.md"},
	{ID: "manual-en-api", Title: "REST API, MCP & Events", Category: "manual-en", Lang: "en", Path: "docs/manual/en/api-and-mcp.md"},
	{ID: "manual-en-deploy", Title: "Deployment & Security", Category: "manual-en", Lang: "en", Path: "docs/manual/en/deployment-and-security.md"},

	// Chinese Manual
	{ID: "manual-zh-start", Title: "快速入门与演练", Category: "manual-zh", Lang: "zh", Path: "docs/manual/zh-CN/getting-started.md"},
	{ID: "manual-zh-cli", Title: "CLI 参数与配置", Category: "manual-zh", Lang: "zh", Path: "docs/manual/zh-CN/cli-and-config.md"},
	{ID: "manual-zh-api", Title: "REST API、MCP 与事件", Category: "manual-zh", Lang: "zh", Path: "docs/manual/zh-CN/api-and-mcp.md"},
	{ID: "manual-zh-deploy", Title: "部署、RBAC 与安全", Category: "manual-zh", Lang: "zh", Path: "docs/manual/zh-CN/deployment-and-security.md"},

	// Engineering & Audit
	{ID: "eng-roadmap", Title: "Roadmap & Progress Ledger", Category: "engineering", Lang: "zh", Path: "docs/roadmap.md"},
	{ID: "eng-slo", Title: "Chaos & SLO Report", Category: "engineering", Lang: "zh", Path: "docs/chaos_slo_report.md"},
	{ID: "eng-audit", Title: "Security Audit & Hardening", Category: "engineering", Lang: "zh", Path: "docs/mysql_grade_audit_and_hardening_plan.md"},
	{ID: "eng-arch", Title: "v4.0 Architecture Redesign", Category: "engineering", Lang: "zh", Path: "docs/architecture_v4_redesign.md"},

	// Project & Community
	{ID: "proj-changelog", Title: "Changelog", Category: "project", Lang: "en", Path: "CHANGELOG.md"},
	{ID: "proj-contributing", Title: "Contributing", Category: "project", Lang: "en", Path: "CONTRIBUTING.md"},
	{ID: "proj-security", Title: "Security Policy", Category: "project", Lang: "en", Path: "SECURITY.md"},
}

var (
	reHeading      = regexp.MustCompile(`^(#{1,6})\s+(.*)$`)
	reFence        = regexp.MustCompile("^```([a-zA-Z0-9_+-]*)$")
	reUnordered    = regexp.MustCompile(`^(\s*)[-*+]\s+(.*)$`)
	reOrdered      = regexp.MustCompile(`^(\s*)\d+\.\s+(.*)$`)
	reHR           = regexp.MustCompile(`^\s*([-*_])\s*([-*_])\s*([-*_])[\s\-*_]*$`)
	reTableSep     = regexp.MustCompile(`^\s*\|?[\s:|\-]+\|[\s:|\-]*$`)
	reInlineCode   = regexp.MustCompile("`([^`]+)`")
	reInlineImage  = regexp.MustCompile(`!\[([^\]]*)\]\(([^)]+)\)`)
	reInlineLink   = regexp.MustCompile(`\[([^\]]+)\]\(([^)]+)\)`)
	reBold         = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	reItalic       = regexp.MustCompile(`(?:^|[^*])\*([^*\n]+)\*`)
	reStrike       = regexp.MustCompile(`~~([^~]+)~~`)
	reHTMLComment  = regexp.MustCompile(`(?s)<!--.*?-->`)
	rePictureBlock = regexp.MustCompile(`(?s)<picture>.*?</picture>`)
	reCenterBlock  = regexp.MustCompile(`(?s)<div align="center">.*?</div>`)
	reHTMLTag      = regexp.MustCompile(`<[^>]+>`)
	reSlugNonAlnum = regexp.MustCompile(`[^\p{L}\p{N}]+`)
	reMultiSpace   = regexp.MustCompile(`\s+`)
)

func main() {
	outDir := flag.String("out", "_site", "Output directory for GitHub Pages artifact")
	repoURL := flag.String("repo-url", "https://github.com/mife-user/evoregistry", "Repository URL for fallback links")
	flag.Parse()

	pathToID := make(map[string]string, len(specs))
	for _, s := range specs {
		pathToID[filepath.ToSlash(filepath.Clean(s.Path))] = s.ID
	}

	assetsDir := filepath.Join(*outDir, "assets")
	if err := os.MkdirAll(assetsDir, 0o755); err != nil {
		fatalf("create assets dir: %v", err)
	}

	assetFiles := []string{"logo.svg", "banner-light.svg", "banner-dark.svg", "architecture.svg"}
	assetDataURIs := make(map[string]string, len(assetFiles))
	for _, name := range assetFiles {
		src := filepath.Join("docs", "assets", name)
		data, err := os.ReadFile(src)
		if err != nil {
			fatalf("read asset %s: %v", src, err)
		}
		if err := os.WriteFile(filepath.Join(assetsDir, name), data, 0o644); err != nil {
			fatalf("write asset %s: %v", name, err)
		}
		assetDataURIs[name] = "data:image/svg+xml;base64," + base64.StdEncoding.EncodeToString(data)
	}

	entries := make([]docEntry, 0, len(specs))
	for _, s := range specs {
		raw, err := os.ReadFile(s.Path)
		if err != nil {
			fatalf("read doc %s: %v", s.Path, err)
		}
		md := strings.ReplaceAll(string(raw), "\r\n", "\n")
		rendered := renderMarkdown(md, s.Path, pathToID, assetDataURIs, *repoURL)
		plain := stripForSearch(md)
		entries = append(entries, docEntry{
			ID:       s.ID,
			Title:    s.Title,
			Category: s.Category,
			Lang:     s.Lang,
			Source:   s.Path,
			HTML:     rendered,
			Plain:    plain,
		})
	}

	docsJSON, err := json.Marshal(entries)
	if err != nil {
		fatalf("marshal docs JSON: %v", err)
	}
	// Extra defense against closing script tag in raw JSON.
	safeJSON := strings.ReplaceAll(string(docsJSON), "</", "<\\/")

	page := buildIndexHTML(safeJSON, assetDataURIs, *repoURL)
	if err := os.WriteFile(filepath.Join(*outDir, "index.html"), []byte(page), 0o644); err != nil {
		fatalf("write index.html: %v", err)
	}
	if err := os.WriteFile(filepath.Join(*outDir, ".nojekyll"), nil, 0o644); err != nil {
		fatalf("write .nojekyll: %v", err)
	}

	fmt.Printf("Built EvoRegistry GitHub Pages portal -> %s/index.html (%d docs, %d bytes)\n",
		*outDir, len(entries), len(page))
}

func fatalf(format string, args ...any) {
	fmt.Fprintf(os.Stderr, format+"\n", args...)
	os.Exit(1)
}

func stripForSearch(md string) string {
	s := reHTMLComment.ReplaceAllString(md, " ")
	s = rePictureBlock.ReplaceAllString(s, " ")
	s = reHTMLTag.ReplaceAllString(s, " ")
	s = reMultiSpace.ReplaceAllString(s, " ")
	s = strings.TrimSpace(s)
	// Keep search payload compact (~18KB per doc max).
	runes := []rune(s)
	if len(runes) > 18000 {
		runes = runes[:18000]
	}
	return string(runes)
}

func slugify(text string, used map[string]int) string {
	clean := reHTMLTag.ReplaceAllString(text, "")
	clean = strings.TrimSpace(strings.ToLower(clean))
	slug := strings.Trim(reSlugNonAlnum.ReplaceAllString(clean, "-"), "-")
	if slug == "" {
		slug = "section"
	}
	if n := used[slug]; n > 0 {
		used[slug] = n + 1
		return fmt.Sprintf("%s-%d", slug, n)
	}
	used[slug] = 1
	return slug
}

func resolveLink(href, sourcePath string, pathToID map[string]string, assetDataURIs map[string]string, repoURL string) (target string, isInternal bool) {
	h := strings.TrimSpace(href)
	if h == "" || strings.HasPrefix(h, "#") || strings.HasPrefix(h, "http://") || strings.HasPrefix(h, "https://") || strings.HasPrefix(h, "mailto:") {
		return h, false
	}
	if strings.HasPrefix(h, "file:///") {
		if idx := strings.Index(strings.ToLower(h), "/evoregistry/"); idx >= 0 {
			h = h[idx+len("/evoregistry/"):]
		} else {
			return h, false
		}
	}
	anchor := ""
	if i := strings.IndexByte(h, '#'); i >= 0 {
		anchor = h[i:]
		h = h[:i]
	}
	baseDir := filepath.Dir(sourcePath)
	resolved := filepath.ToSlash(filepath.Clean(filepath.Join(baseDir, h)))
	if strings.HasPrefix(resolved, "docs/assets/") {
		name := filepath.Base(resolved)
		if uri, ok := assetDataURIs[name]; ok {
			return uri, false
		}
	}
	if id, ok := pathToID[resolved]; ok {
		if anchor != "" {
			return "#doc=" + id + "&h=" + strings.TrimPrefix(anchor, "#"), true
		}
		return "#doc=" + id, true
	}
	// Fallback to GitHub blob URL for source files not bundled into the docs reader.
	return strings.TrimRight(repoURL, "/") + "/blob/main/" + strings.TrimLeft(resolved, "/") + anchor, false
}

func renderInline(raw, sourcePath string, pathToID, assetDataURIs map[string]string, repoURL string) string {
	// Stash inline code spans so formatting regexes do not touch code content.
	var codes []string
	text := reInlineCode.ReplaceAllStringFunc(raw, func(m string) string {
		inner := m[1 : len(m)-1]
		idx := len(codes)
		codes = append(codes, "<code>"+html.EscapeString(inner)+"</code>")
		return fmt.Sprintf("\x00CODE%d\x00", idx)
	})

	// Escape remaining HTML first (zero XSS).
	text = html.EscapeString(text)

	// Restore images (explicitly matched before links).
	text = reInlineImage.ReplaceAllStringFunc(text, func(m string) string {
		sub := reInlineImage.FindStringSubmatch(m)
		alt, src := sub[1], html.UnescapeString(sub[2])
		resolved, _ := resolveLink(src, sourcePath, pathToID, assetDataURIs, repoURL)
		return fmt.Sprintf(`<img src="%s" alt="%s" class="doc-img" loading="lazy" />`, html.EscapeString(resolved), alt)
	})

	// Links
	text = reInlineLink.ReplaceAllStringFunc(text, func(m string) string {
		sub := reInlineLink.FindStringSubmatch(m)
		label, href := sub[1], html.UnescapeString(sub[2])
		resolved, internal := resolveLink(href, sourcePath, pathToID, assetDataURIs, repoURL)
		if internal {
			return fmt.Sprintf(`<a href="%s" class="doc-link" data-doc-link="1">%s</a>`, html.EscapeString(resolved), label)
		}
		if strings.HasPrefix(resolved, "http://") || strings.HasPrefix(resolved, "https://") {
			return fmt.Sprintf(`<a href="%s" target="_blank" rel="noopener noreferrer">%s</a>`, html.EscapeString(resolved), label)
		}
		return fmt.Sprintf(`<a href="%s">%s</a>`, html.EscapeString(resolved), label)
	})

	// Bold, Strike, Italic
	text = reBold.ReplaceAllString(text, "<strong>$1</strong>")
	text = reStrike.ReplaceAllString(text, "<del>$1</del>")
	text = reItalic.ReplaceAllStringFunc(text, func(m string) string {
		prefix := ""
		inner := m
		if !strings.HasPrefix(m, "*") {
			prefix = m[:1]
			inner = m[1:]
		}
		inner = strings.Trim(inner, "*")
		return prefix + "<em>" + inner + "</em>"
	})

	for i, c := range codes {
		text = strings.ReplaceAll(text, fmt.Sprintf("\x00CODE%d\x00", i), c)
	}
	return text
}

func renderMarkdown(md, sourcePath string, pathToID, assetDataURIs map[string]string, repoURL string) string {
	// For READMEs, strip the top centered hero/badge block since the portal provides its own header.
	md = reHTMLComment.ReplaceAllString(md, "")
	if strings.HasPrefix(filepath.Base(sourcePath), "README") {
		if loc := reCenterBlock.FindStringIndex(md); loc != nil && loc[0] < 10 {
			md = strings.TrimSpace(md[loc[1]:])
			md = strings.TrimPrefix(md, "---")
		}
	}
	// Replace embedded architecture HTML <p align="center"><img .../></p> with markdown image.
	md = rePictureBlock.ReplaceAllString(md, "")
	lines := strings.Split(md, "\n")

	var out bytes.Buffer
	usedSlugs := make(map[string]int)

	inFence := false
	fenceLang := ""
	var fenceLines []string

	closeList := func(stack *[]string) {
		for len(*stack) > 0 {
			tag := (*stack)[len(*stack)-1]
			*stack = (*stack)[:len(*stack)-1]
			out.WriteString("</" + tag + ">\n")
		}
	}

	var listStack []string
	var paraLines []string
	flushPara := func() {
		if len(paraLines) == 0 {
			return
		}
		joined := strings.TrimSpace(strings.Join(paraLines, " "))
		paraLines = paraLines[:0]
		if joined == "" {
			return
		}
		// Keep simple centered architecture image wrapper if present.
		if strings.Contains(joined, "architecture.svg") {
			if uri, ok := assetDataURIs["architecture.svg"]; ok {
				fmt.Fprintf(&out, `<figure class="doc-figure"><img src="%s" alt="EvoRegistry v4.0 Architecture" class="doc-img arch-img" /></figure>`+"\n", uri)
				return
			}
		}
		if strings.HasPrefix(joined, "<p") || strings.HasPrefix(joined, "</p") || strings.HasPrefix(joined, "<img") {
			return
		}
		out.WriteString("<p>" + renderInline(joined, sourcePath, pathToID, assetDataURIs, repoURL) + "</p>\n")
	}

	splitTableRow := func(line string) []string {
		t := strings.TrimSpace(line)
		t = strings.TrimPrefix(t, "|")
		t = strings.TrimSuffix(t, "|")
		parts := strings.Split(t, "|")
		for i := range parts {
			parts[i] = strings.TrimSpace(parts[i])
		}
		return parts
	}

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		trimmed := strings.TrimSpace(line)

		if inFence {
			if trimmed == "```" {
				code := strings.Join(fenceLines, "\n")
				langLabel := fenceLang
				if langLabel == "" {
					langLabel = "text"
				}
				if langLabel == "mermaid" {
					fmt.Fprintf(&out, `<div class="code-card mermaid-card"><div class="code-head"><span class="code-lang">mermaid diagram</span><button type="button" class="copy-btn" data-copy="1">Copy</button></div><pre><code>%s</code></pre></div>`+"\n",
						html.EscapeString(code))
				} else {
					fmt.Fprintf(&out, `<div class="code-card"><div class="code-head"><span class="code-lang">%s</span><button type="button" class="copy-btn" data-copy="1">Copy</button></div><pre><code class="lang-%s">%s</code></pre></div>`+"\n",
						html.EscapeString(langLabel), html.EscapeString(langLabel), html.EscapeString(code))
				}
				inFence = false
				fenceLang = ""
				fenceLines = nil
			} else {
				fenceLines = append(fenceLines, line)
			}
			continue
		}

		if m := reFence.FindStringSubmatch(trimmed); m != nil {
			flushPara()
			closeList(&listStack)
			inFence = true
			fenceLang = m[1]
			fenceLines = nil
			continue
		}

		if trimmed == "" {
			flushPara()
			closeList(&listStack)
			continue
		}

		if reHR.MatchString(trimmed) && !strings.HasPrefix(trimmed, "|") {
			flushPara()
			closeList(&listStack)
			out.WriteString("<hr />\n")
			continue
		}

		// Headings
		if m := reHeading.FindStringSubmatch(trimmed); m != nil {
			flushPara()
			closeList(&listStack)
			lvl := len(m[1])
			titleRaw := strings.TrimSpace(m[2])
			slug := slugify(titleRaw, usedSlugs)
			fmt.Fprintf(&out, `<h%d id="%s">%s <a class="anchor" href="#%s" aria-label="Anchor">#</a></h%d>`+"\n",
				lvl, html.EscapeString(slug), renderInline(titleRaw, sourcePath, pathToID, assetDataURIs, repoURL), html.EscapeString(slug), lvl)
			continue
		}

		// GFM Table
		if strings.Contains(line, "|") && i+1 < len(lines) && reTableSep.MatchString(lines[i+1]) {
			flushPara()
			closeList(&listStack)
			headers := splitTableRow(line)
			i += 2
			out.WriteString(`<div class="table-wrap"><table><thead><tr>`)
			for _, h := range headers {
				out.WriteString("<th>" + renderInline(h, sourcePath, pathToID, assetDataURIs, repoURL) + "</th>")
			}
			out.WriteString("</tr></thead><tbody>\n")
			for i < len(lines) && strings.Contains(lines[i], "|") && strings.TrimSpace(lines[i]) != "" {
				cells := splitTableRow(lines[i])
				out.WriteString("<tr>")
				for c := 0; c < len(headers); c++ {
					val := ""
					if c < len(cells) {
						val = cells[c]
					}
					out.WriteString("<td>" + renderInline(val, sourcePath, pathToID, assetDataURIs, repoURL) + "</td>")
				}
				out.WriteString("</tr>\n")
				i++
			}
			i--
			out.WriteString("</tbody></table></div>\n")
			continue
		}

		// Blockquote
		if strings.HasPrefix(trimmed, ">") {
			flushPara()
			closeList(&listStack)
			var bq []string
			for i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), ">") {
				t := strings.TrimSpace(lines[i])
				t = strings.TrimPrefix(t, ">")
				bq = append(bq, strings.TrimSpace(t))
				i++
			}
			i--
			body := strings.Join(bq, " ")
			out.WriteString("<blockquote>" + renderInline(body, sourcePath, pathToID, assetDataURIs, repoURL) + "</blockquote>\n")
			continue
		}

		// Lists
		if m := reUnordered.FindStringSubmatch(line); m != nil {
			flushPara()
			if len(listStack) == 0 || listStack[len(listStack)-1] != "ul" {
				closeList(&listStack)
				listStack = append(listStack, "ul")
				out.WriteString("<ul>\n")
			}
			item := m[2]
			if strings.HasPrefix(item, "[x] ") || strings.HasPrefix(item, "[X] ") {
				out.WriteString(`<li class="task-item"><span class="task-box checked">✓</span>` + renderInline(item[4:], sourcePath, pathToID, assetDataURIs, repoURL) + "</li>\n")
			} else if strings.HasPrefix(item, "[ ] ") {
				out.WriteString(`<li class="task-item"><span class="task-box"></span>` + renderInline(item[4:], sourcePath, pathToID, assetDataURIs, repoURL) + "</li>\n")
			} else {
				out.WriteString("<li>" + renderInline(item, sourcePath, pathToID, assetDataURIs, repoURL) + "</li>\n")
			}
			continue
		}
		if m := reOrdered.FindStringSubmatch(line); m != nil {
			flushPara()
			if len(listStack) == 0 || listStack[len(listStack)-1] != "ol" {
				closeList(&listStack)
				listStack = append(listStack, "ol")
				out.WriteString("<ol>\n")
			}
			out.WriteString("<li>" + renderInline(m[2], sourcePath, pathToID, assetDataURIs, repoURL) + "</li>\n")
			continue
		}

		// Skip raw HTML alignment tags
		if strings.HasPrefix(trimmed, "<p align=") || trimmed == "</p>" || strings.HasPrefix(trimmed, "<img alt=") {
			continue
		}

		paraLines = append(paraLines, trimmed)
	}

	flushPara()
	closeList(&listStack)
	return out.String()
}

func buildIndexHTML(safeDocsJSON string, assets map[string]string, repoURL string) string {
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="UTF-8" />
<meta name="viewport" content="width=device-width, initial-scale=1.0" />
<title>EvoRegistry — AI-Native Multi-Agent Tool Registry Docs</title>
<link rel="icon" type="image/svg+xml" href="` + assets["logo.svg"] + `" />
<style>
  :root {
    --bg: #f8fafc;
    --bg-elev: #ffffff;
    --bg-soft: #f1f5f9;
    --bg-code: #0f172a;
    --border: #e2e8f0;
    --text: #0f172a;
    --text-2: #475569;
    --text-3: #64748b;
    --accent: #1664c0;
    --accent-2: #0284c7;
    --green: #059669;
    --green-soft: #ecfdf5;
    --blue-soft: #eff6ff;
    --shadow: 0 10px 30px -12px rgba(15, 23, 42, 0.14);
    --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", "Microsoft YaHei", "Hiragino Sans", sans-serif;
    --font-mono: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace;
    --nav-h: 62px;
    --side-w: 272px;
    --toc-w: 224px;
  }
  html[data-theme="dark"] {
    --bg: #0b1120;
    --bg-elev: #111a2e;
    --bg-soft: #16223b;
    --bg-code: #060b14;
    --border: rgba(148, 163, 184, 0.18);
    --text: #f1f5f9;
    --text-2: #cbd5e1;
    --text-3: #94a3b8;
    --accent: #38bdf8;
    --accent-2: #60a5fa;
    --green: #34d399;
    --green-soft: rgba(16, 185, 129, 0.12);
    --blue-soft: rgba(56, 189, 248, 0.12);
    --shadow: 0 18px 40px -16px rgba(0, 0, 0, 0.55);
  }
  * { box-sizing: border-box; margin: 0; padding: 0; }
  html { scroll-behavior: smooth; }
  body {
    font-family: var(--font-sans);
    background: var(--bg);
    color: var(--text);
    line-height: 1.65;
    min-height: 100vh;
  }
  a { color: var(--accent); text-decoration: none; }
  a:hover { text-decoration: underline; }

  /* Top Navbar */
  .navbar {
    position: sticky; top: 0; z-index: 40;
    height: var(--nav-h);
    display: flex; align-items: center; justify-content: space-between;
    padding: 0 20px;
    background: color-mix(in srgb, var(--bg) 86%, transparent);
    backdrop-filter: blur(12px);
    border-bottom: 1px solid var(--border);
    gap: 14px;
  }
  .brand {
    display: flex; align-items: center; gap: 10px;
    font-weight: 800; font-size: 17px; color: var(--text); cursor: pointer;
    white-space: nowrap;
  }
  .brand:hover { text-decoration: none; }
  .brand img { width: 32px; height: 32px; border-radius: 8px; }
  .brand .ver {
    font-size: 11px; font-weight: 700; font-family: var(--font-mono);
    padding: 2px 7px; border-radius: 999px;
    background: var(--green-soft); color: var(--green);
    border: 1px solid color-mix(in srgb, var(--green) 35%, transparent);
  }
  .nav-center { display: flex; align-items: center; gap: 6px; flex: 1; max-width: 440px; }
  .search-wrap { position: relative; width: 100%; }
  .search-input {
    width: 100%; height: 36px; border-radius: 10px;
    border: 1px solid var(--border); background: var(--bg-soft);
    color: var(--text); padding: 0 56px 0 34px; font-size: 13px;
    outline: none; transition: border-color .15s;
  }
  .search-input:focus { border-color: var(--accent); background: var(--bg-elev); }
  .search-icon { position: absolute; left: 11px; top: 50%; transform: translateY(-50%); color: var(--text-3); font-size: 13px; pointer-events: none; }
  .search-kbd {
    position: absolute; right: 8px; top: 50%; transform: translateY(-50%);
    font-family: var(--font-mono); font-size: 11px; color: var(--text-3);
    border: 1px solid var(--border); border-radius: 5px; padding: 1px 5px;
    pointer-events: none;
  }
  .search-results {
    display: none; position: absolute; top: 42px; left: 0; right: 0;
    background: var(--bg-elev); border: 1px solid var(--border);
    border-radius: 12px; box-shadow: var(--shadow);
    max-height: 360px; overflow-y: auto; padding: 6px; z-index: 60;
  }
  .search-results.open { display: block; }
  .search-item {
    display: block; padding: 8px 10px; border-radius: 8px; color: var(--text); cursor: pointer;
  }
  .search-item:hover { background: var(--bg-soft); text-decoration: none; }
  .search-item .st { font-weight: 600; font-size: 13px; display: flex; justify-content: space-between; }
  .search-item .sc { font-size: 11px; color: var(--text-3); font-family: var(--font-mono); }
  .search-item .ss { font-size: 12px; color: var(--text-2); margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }

  .nav-right { display: flex; align-items: center; gap: 8px; }
  .nav-btn, .lang-sel {
    height: 34px; padding: 0 11px; border-radius: 8px;
    border: 1px solid var(--border); background: var(--bg-elev);
    color: var(--text); font-size: 13px; font-weight: 600; cursor: pointer;
    display: inline-flex; align-items: center; gap: 5px; white-space: nowrap;
  }
  .nav-btn:hover, .lang-sel:hover { background: var(--bg-soft); text-decoration: none; }
  .menu-toggle { display: none; }

  /* Landing Page */
  .landing { max-width: 1160px; margin: 0 auto; padding: 36px 24px 80px; }
  .hero {
    position: relative; overflow: hidden;
    border-radius: 22px; border: 1px solid var(--border);
    background: radial-gradient(circle at 12% 18%, rgba(56,189,248,0.16), transparent 44%),
                radial-gradient(circle at 86% 80%, rgba(16,185,129,0.14), transparent 42%),
                var(--bg-elev);
    padding: 48px 42px;
    box-shadow: var(--shadow);
    text-align: center;
  }
  .hero-logo { width: 84px; height: 84px; border-radius: 20px; margin-bottom: 18px; box-shadow: 0 12px 28px rgba(2,132,199,0.28); }
  .hero-pill {
    display: inline-flex; align-items: center; gap: 6px;
    font-family: var(--font-mono); font-size: 12px; font-weight: 600;
    padding: 4px 12px; border-radius: 999px;
    background: var(--blue-soft); color: var(--accent);
    border: 1px solid color-mix(in srgb, var(--accent) 32%, transparent);
    margin-bottom: 16px;
  }
  .hero h1 { font-size: clamp(32px, 5vw, 54px); font-weight: 850; letter-spacing: -0.03em; line-height: 1.12; }
  .hero h1 .grad {
    background: linear-gradient(120deg, #38bdf8, #3b82f6, #10b981);
    -webkit-background-clip: text; background-clip: text; color: transparent;
  }
  .hero p.lead { max-width: 720px; margin: 16px auto 26px; font-size: 17px; color: var(--text-2); }
  .hero-cta { display: flex; gap: 12px; justify-content: center; flex-wrap: wrap; }
  .btn-primary, .btn-secondary {
    height: 44px; padding: 0 22px; border-radius: 12px;
    font-weight: 700; font-size: 14px; cursor: pointer;
    display: inline-flex; align-items: center; gap: 8px; border: 1px solid transparent;
    transition: transform .12s, background .15s;
  }
  .btn-primary {
    background: linear-gradient(135deg, #1664c0, #0284c7);
    color: #fff; box-shadow: 0 8px 20px -6px rgba(2,132,199,0.55);
  }
  .btn-primary:hover { transform: translateY(-1px); text-decoration: none; }
  .btn-secondary {
    background: var(--bg-soft); color: var(--text); border-color: var(--border);
  }
  .btn-secondary:hover { background: var(--bg-elev); text-decoration: none; transform: translateY(-1px); }

  .stats-grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr));
    gap: 14px; margin-top: 28px;
  }
  .stat-card {
    background: var(--bg-elev); border: 1px solid var(--border);
    border-radius: 14px; padding: 18px 16px; text-align: left;
  }
  .stat-val { font-family: var(--font-mono); font-size: 24px; font-weight: 800; color: var(--accent); }
  .stat-val.green { color: var(--green); }
  .stat-lbl { font-size: 12.5px; font-weight: 600; color: var(--text); margin-top: 4px; }
  .stat-sub { font-size: 11px; color: var(--text-3); margin-top: 2px; }

  .section { margin-top: 52px; }
  .section-title { font-size: 26px; font-weight: 800; letter-spacing: -0.02em; margin-bottom: 8px; }
  .section-sub { color: var(--text-2); margin-bottom: 20px; font-size: 14.5px; }

  /* Quickstart tabs */
  .tabs { display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 12px; }
  .tab-btn {
    padding: 7px 14px; border-radius: 9px; border: 1px solid var(--border);
    background: var(--bg-elev); color: var(--text-2); font-size: 13px; font-weight: 600; cursor: pointer;
  }
  .tab-btn.active { background: var(--blue-soft); color: var(--accent); border-color: color-mix(in srgb, var(--accent) 45%, transparent); }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  /* Bento Features */
  .bento { display: grid; grid-template-columns: repeat(auto-fit, minmax(255px, 1fr)); gap: 14px; }
  .feat {
    background: var(--bg-elev); border: 1px solid var(--border); border-radius: 16px;
    padding: 20px; transition: border-color .15s, transform .15s;
  }
  .feat:hover { border-color: color-mix(in srgb, var(--accent) 45%, transparent); transform: translateY(-2px); }
  .feat-ico {
    width: 34px; height: 34px; border-radius: 10px;
    background: var(--blue-soft); color: var(--accent);
    display: flex; align-items: center; justify-content: center;
    font-size: 16px; margin-bottom: 12px;
  }
  .feat h3 { font-size: 15.5px; font-weight: 750; margin-bottom: 6px; }
  .feat p { font-size: 13.5px; color: var(--text-2); }

  .arch-frame {
    background: var(--bg-elev); border: 1px solid var(--border);
    border-radius: 18px; padding: 14px; box-shadow: var(--shadow);
  }
  .arch-frame img { width: 100%; height: auto; display: block; border-radius: 12px; }

  /* Docs Layout */
  .docs-layout {
    display: none; max-width: 1420px; margin: 0 auto;
    grid-template-columns: var(--side-w) minmax(0, 1fr) var(--toc-w);
    gap: 24px; padding: 0 20px 64px;
  }
  .docs-layout.active { display: grid; }
  .sidebar {
    position: sticky; top: var(--nav-h); height: calc(100vh - var(--nav-h));
    overflow-y: auto; padding: 22px 10px 40px 0; border-right: 1px solid var(--border);
  }
  .side-group { margin-bottom: 20px; }
  .side-title {
    font-size: 11px; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase;
    color: var(--text-3); padding: 0 10px 6px;
  }
  .side-link {
    display: block; padding: 6px 10px; border-radius: 8px; font-size: 13.5px;
    color: var(--text-2); font-weight: 500; margin-bottom: 2px;
  }
  .side-link:hover { background: var(--bg-soft); color: var(--text); text-decoration: none; }
  .side-link.active { background: var(--blue-soft); color: var(--accent); font-weight: 700; }

  .doc-main { padding: 28px 12px 40px; min-width: 0; }
  .doc-meta {
    display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 8px;
    margin-bottom: 18px; padding-bottom: 12px; border-bottom: 1px solid var(--border);
    font-size: 12px; color: var(--text-3); font-family: var(--font-mono);
  }
  .doc-body h1 { font-size: 30px; font-weight: 850; margin: 4px 0 16px; letter-spacing: -0.02em; line-height: 1.2; }
  .doc-body h2 { font-size: 21px; font-weight: 750; margin: 30px 0 12px; padding-bottom: 6px; border-bottom: 1px solid var(--border); }
  .doc-body h3 { font-size: 17px; font-weight: 700; margin: 22px 0 8px; }
  .doc-body h4 { font-size: 15px; font-weight: 700; margin: 16px 0 6px; }
  .doc-body p { margin: 10px 0; color: var(--text-2); }
  .doc-body ul, .doc-body ol { margin: 10px 0 12px 22px; color: var(--text-2); }
  .doc-body li { margin: 4px 0; }
  .doc-body li.task-item { list-style: none; margin-left: -20px; display: flex; align-items: flex-start; gap: 8px; }
  .task-box {
    width: 16px; height: 16px; border-radius: 4px; border: 1.5px solid var(--border);
    display: inline-flex; align-items: center; justify-content: center; font-size: 11px; margin-top: 4px; flex-shrink: 0;
  }
  .task-box.checked { background: var(--green); border-color: var(--green); color: #052e16; font-weight: 900; }
  .doc-body hr { border: 0; border-top: 1px solid var(--border); margin: 26px 0; }
  .doc-body blockquote {
    border-left: 3.5px solid var(--accent); background: var(--blue-soft);
    padding: 12px 16px; border-radius: 0 10px 10px 0; margin: 14px 0; color: var(--text);
    font-size: 14px;
  }
  .doc-body code {
    font-family: var(--font-mono); font-size: 0.88em;
    background: var(--bg-soft); color: var(--text);
    padding: 2px 6px; border-radius: 6px;
  }
  .doc-body .anchor { color: var(--text-3); opacity: 0; margin-left: 6px; font-weight: 400; text-decoration: none; }
  .doc-body h1:hover .anchor, .doc-body h2:hover .anchor, .doc-body h3:hover .anchor { opacity: 1; }
  .doc-img { max-width: 100%; height: auto; border-radius: 12px; border: 1px solid var(--border); margin: 10px 0; }
  .doc-figure { margin: 16px 0; }

  .code-card {
    background: var(--bg-code); color: #e2e8f0; border-radius: 12px;
    border: 1px solid rgba(148, 163, 184, 0.2); overflow: hidden; margin: 14px 0;
  }
  .code-head {
    display: flex; align-items: center; justify-content: space-between;
    padding: 7px 14px; background: rgba(255,255,255,0.04);
    border-bottom: 1px solid rgba(148,163,184,0.14);
  }
  .code-lang { font-family: var(--font-mono); font-size: 11px; color: #94a3b8; text-transform: uppercase; letter-spacing: 0.06em; }
  .copy-btn {
    background: rgba(255,255,255,0.08); color: #e2e8f0; border: 1px solid rgba(255,255,255,0.14);
    border-radius: 6px; padding: 3px 10px; font-size: 11px; font-weight: 600; cursor: pointer;
  }
  .copy-btn:hover { background: rgba(56,189,248,0.22); }
  .code-card pre { padding: 14px 16px; overflow-x: auto; font-family: var(--font-mono); font-size: 13px; line-height: 1.55; }
  .code-card pre code { background: none; color: inherit; padding: 0; font-size: inherit; }

  .table-wrap { overflow-x: auto; margin: 14px 0; border: 1px solid var(--border); border-radius: 12px; }
  table { width: 100%; border-collapse: collapse; font-size: 13.5px; background: var(--bg-elev); }
  th, td { padding: 10px 12px; border-bottom: 1px solid var(--border); text-align: left; vertical-align: top; }
  th { background: var(--bg-soft); font-weight: 700; color: var(--text); white-space: nowrap; }
  tr:last-child td { border-bottom: 0; }

  .doc-nav {
    display: flex; justify-content: space-between; gap: 12px; margin-top: 38px;
    padding-top: 18px; border-top: 1px solid var(--border);
  }
  .doc-nav a {
    padding: 12px 16px; border: 1px solid var(--border); border-radius: 12px;
    background: var(--bg-elev); font-weight: 600; font-size: 13.5px; color: var(--text);
  }
  .doc-nav a:hover { border-color: var(--accent); text-decoration: none; }

  .toc {
    position: sticky; top: var(--nav-h); height: calc(100vh - var(--nav-h));
    overflow-y: auto; padding: 26px 0 40px 8px;
  }
  .toc-title { font-size: 11px; font-weight: 800; letter-spacing: 0.08em; text-transform: uppercase; color: var(--text-3); margin-bottom: 10px; }
  .toc a { display: block; font-size: 12.5px; color: var(--text-3); padding: 3px 0; line-height: 1.45; }
  .toc a.lvl3 { padding-left: 12px; font-size: 12px; }
  .toc a:hover { color: var(--accent); text-decoration: none; }

  footer {
    border-top: 1px solid var(--border); padding: 26px 24px; text-align: center;
    font-size: 13px; color: var(--text-3);
  }

  @media (max-width: 1120px) {
    .docs-layout.active { grid-template-columns: var(--side-w) minmax(0, 1fr); }
    .toc { display: none; }
  }
  @media (max-width: 820px) {
    .menu-toggle { display: inline-flex; }
    .nav-center { display: none; }
    .hero { padding: 32px 20px; }
    .docs-layout.active { grid-template-columns: 1fr; padding: 0 14px 48px; }
    .sidebar {
      display: none; position: fixed; left: 0; top: var(--nav-h); bottom: 0;
      width: 280px; background: var(--bg-elev); padding: 18px 14px;
      z-index: 50; box-shadow: var(--shadow);
    }
    .sidebar.mobile-open { display: block; }
  }
</style>
</head>
<body>

<header class="navbar">
  <div style="display:flex;align-items:center;gap:10px;">
    <button type="button" class="nav-btn menu-toggle" id="menuToggle" aria-label="Menu">☰</button>
    <a class="brand" href="#home" id="brandHome">
      <img src="` + assets["logo.svg"] + `" alt="EvoRegistry" />
      <span>EvoRegistry</span>
      <span class="ver">v1.0.0 GA</span>
    </a>
  </div>
  <div class="nav-center">
    <div class="search-wrap">
      <span class="search-icon">⌕</span>
      <input type="search" class="search-input" id="searchInput" placeholder="Search docs, APIs, CLI flags..." autocomplete="off" />
      <span class="search-kbd">Ctrl K</span>
      <div class="search-results" id="searchResults"></div>
    </div>
  </div>
  <div class="nav-right">
    <button type="button" class="nav-btn" id="openDocsBtn">Docs</button>
    <select class="lang-sel" id="langSelect" aria-label="Language">
      <option value="en">English</option>
      <option value="zh">简体中文</option>
      <option value="ja">日本語</option>
    </select>
    <button type="button" class="nav-btn" id="themeToggle" aria-label="Toggle theme">☀</button>
    <a class="nav-btn" href="` + html.EscapeString(repoURL) + `" target="_blank" rel="noopener noreferrer">GitHub ↗</a>
  </div>
</header>

<main id="landingView" class="landing">
  <section class="hero">
    <img class="hero-logo" src="` + assets["logo.svg"] + `" alt="EvoRegistry Logo" />
    <div class="hero-pill" id="heroPill">Pure Go 1.24 · 0 External Dependencies · MIT License</div>
    <h1><span class="grad">EvoRegistry</span><br /><span id="heroTagline">Control Plane for Production AI Agent Tools</span></h1>
    <p class="lead" id="heroLead">The npm + Git + CI/CD infrastructure for multi-agent systems: immutable RFC 8785 ledger, lock-free semantic alias routing, 3-tier zero-trust sandboxes, bounded 3-attempt self-healing, and native MCP &amp; OpenTelemetry.</p>
    <div class="hero-cta">
      <a class="btn-primary" href="#doc=manual-en-start" id="ctaStart">Get Started →</a>
      <a class="btn-secondary" href="#doc=readme-en" id="ctaRead">Read Full Overview</a>
      <a class="btn-secondary" href="` + html.EscapeString(repoURL) + `" target="_blank" rel="noopener noreferrer">View on GitHub</a>
    </div>

    <div class="stats-grid">
      <div class="stat-card">
        <div class="stat-val green">100.00%</div>
        <div class="stat-lbl" data-i18n="statAvail">Routing Availability</div>
        <div class="stat-sub">32,000 / 32,000 (in-memory)</div>
      </div>
      <div class="stat-card">
        <div class="stat-val">612.6µs</div>
        <div class="stat-lbl" data-i18n="statRollback">Max Rollback MTTR</div>
        <div class="stat-sub">avg 6.126µs (100 runs)</div>
      </div>
      <div class="stat-card">
        <div class="stat-val">967.6ms</div>
        <div class="stat-lbl" data-i18n="statHeal">Real Python Self-Heal</div>
        <div class="stat-sub">2 crashes → AST → probation</div>
      </div>
      <div class="stat-card">
        <div class="stat-val green">80.1%</div>
        <div class="stat-lbl" data-i18n="statCov">Statement Coverage</div>
        <div class="stat-sub">15,498 / 19,353 statements</div>
      </div>
      <div class="stat-card">
        <div class="stat-val">7 / 7</div>
        <div class="stat-lbl" data-i18n="statFuzz">Native Go Fuzz Targets</div>
        <div class="stat-sub">Zero panics · Zero OOM</div>
      </div>
      <div class="stat-card">
        <div class="stat-val green">0</div>
        <div class="stat-lbl" data-i18n="statDeps">Third-Party Go Deps</div>
        <div class="stat-sub">100% pure Go 1.24 stdlib</div>
      </div>
    </div>
  </section>

  <section class="section">
    <h2 class="section-title" id="qsTitle">Quick Start in 60 Seconds</h2>
    <p class="section-sub" id="qsSub">Single static binary with zero external network dependencies. Choose your topology:</p>
    <div class="tabs">
      <button type="button" class="tab-btn active" data-tab="tab-dev">All-in-One (--dev)</button>
      <button type="button" class="tab-btn" data-tab="tab-llm">Subprocess + LLM</button>
      <button type="button" class="tab-btn" data-tab="tab-mcp">MCP Stdio</button>
      <button type="button" class="tab-btn" data-tab="tab-compose">Docker Compose</button>
      <button type="button" class="tab-btn" data-tab="tab-helm">Kubernetes Helm</button>
    </div>
    <div class="tab-panel active" id="tab-dev">
      <div class="code-card"><div class="code-head"><span class="code-lang">bash</span><button type="button" class="copy-btn" data-copy="1">Copy</button></div><pre><code>go vet ./...
go test -race -count=1 ./...
make build
./bin/evoregistry server --dev --addr 127.0.0.1:8080</code></pre></div>
    </div>
    <div class="tab-panel" id="tab-llm">
      <div class="code-card"><div class="code-head"><span class="code-lang">bash</span><button type="button" class="copy-btn" data-copy="1">Copy</button></div><pre><code>export OPENAI_API_KEY="sk-..."
./bin/evoregistry server --dev --addr 127.0.0.1:8080 \
  --executor subprocess \
  --egress-addr 127.0.0.1:0 \
  --llm-provider openai \
  --llm-model gpt-4o-mini</code></pre></div>
    </div>
    <div class="tab-panel" id="tab-mcp">
      <div class="code-card"><div class="code-head"><span class="code-lang">json</span><button type="button" class="copy-btn" data-copy="1">Copy</button></div><pre><code>{
  "mcpServers": {
    "evoregistry": {
      "command": "/path/to/evoregistry",
      "args": ["mcp-stdio", "--executor", "subprocess", "--egress-addr", "127.0.0.1:0"]
    }
  }
}</code></pre></div>
    </div>
    <div class="tab-panel" id="tab-compose">
      <div class="code-card"><div class="code-head"><span class="code-lang">bash</span><button type="button" class="copy-btn" data-copy="1">Copy</button></div><pre><code>export EVOREGISTRY_ADMIN_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_INTERNAL_TOKEN="$(openssl rand -hex 24)"
export EVOREGISTRY_WEBHOOK_SECRET="$(openssl rand -hex 24)"
docker compose -f deployments/docker-compose.yml up -d</code></pre></div>
    </div>
    <div class="tab-panel" id="tab-helm">
      <div class="code-card"><div class="code-head"><span class="code-lang">bash</span><button type="button" class="copy-btn" data-copy="1">Copy</button></div><pre><code>helm lint deployments/helm/evoregistry
helm install evoregistry deployments/helm/evoregistry \
  --namespace evoregistry --create-namespace \
  --set storage.driver=postgres \
  --set networkPolicy.enabled=true</code></pre></div>
    </div>
  </section>

  <section class="section">
    <h2 class="section-title" id="archTitle">Four-Plane Zero-Trust Architecture</h2>
    <p class="section-sub" id="archSub">Run as a single binary locally or split cleanly into 6 hardened microservices in production.</p>
    <div class="arch-frame">
      <img src="` + assets["architecture.svg"] + `" alt="EvoRegistry v4.0 Four-Plane Architecture" />
    </div>
  </section>

  <section class="section">
    <h2 class="section-title" id="featTitle">Enterprise-Grade Capabilities</h2>
    <p class="section-sub" id="featSub">Everything needed to govern, isolate, observe, and safely evolve agent tools.</p>
    <div class="bento">
      <div class="feat"><div class="feat-ico">🔒</div><h3>Immutable Ledger</h3><p>RFC 8785 Canonical JSON SHA-256 content addressing, append-only signed Attestations, and Transactional Outbox replay.</p></div>
      <div class="feat"><div class="feat-ico">⚡</div><h3>Lock-Free Routing</h3><p><code>atomic.Pointer</code> dual-layer router supporting direct, shadow mirror, canary split, probation, and instant rollback.</p></div>
      <div class="feat"><div class="feat-ico">🛡</div><h3>Dual-Lock Gateway</h3><p>Blocks <code>darwin</code> from widening security manifests or contracts; isolated <code>python -I</code> AST scans with Fail-Closed defaults.</p></div>
      <div class="feat"><div class="feat-ico">📦</div><h3>3-Tier Sandboxes</h3><p>Tier 0 Subprocess (Python/Node), Tier 1 Docker/Podman read-only containers, and Tier 2 Firecracker MicroVM / Wasmtime.</p></div>
      <div class="feat"><div class="feat-ico">🧬</div><h3>Bounded Self-Healing</h3><p>Recursive PII/secret redaction, distributed locks (Advisory / Redlock), BudgetGuard, and hard circuit-break after 3 attempts.</p></div>
      <div class="feat"><div class="feat-ico">🔌</div><h3>Native MCP &amp; DAG</h3><p>Streamable HTTP, legacy SSE, and Stdio with live <code>list_changed</code> pushes plus concurrent Skill DAG orchestration.</p></div>
      <div class="feat"><div class="feat-ico">👥</div><h3>Multi-Tenant RBAC</h3><p>Namespace isolation, 5 least-privilege roles with Segregation of Duties, and tamper-evident SHA-256 hash-chained audit logs.</p></div>
      <div class="feat"><div class="feat-ico">📊</div><h3>Native OpenTelemetry</h3><p>Prometheus 0.0.4 <code>/metrics</code>, OTLP/HTTP JSON export, W3C <code>traceparent</code>, Grafana dashboard, and SLO alert rules.</p></div>
    </div>
  </section>
</main>

<div id="docsLayout" class="docs-layout">
  <aside class="sidebar" id="sidebar"></aside>
  <article class="doc-main">
    <div class="doc-meta">
      <span id="docSource">README.md</span>
      <a id="docEdit" href="` + html.EscapeString(repoURL) + `" target="_blank" rel="noopener noreferrer">View source on GitHub ↗</a>
    </div>
    <div class="doc-body" id="docBody"></div>
    <nav class="doc-nav" id="docNav"></nav>
  </article>
  <aside class="toc">
    <div class="toc-title">On this page</div>
    <div id="tocList"></div>
  </aside>
</div>

<footer>
  <strong>EvoRegistry</strong> (智体工具舱) · v1.0.0 GA · MIT License · 100% Pure Go 1.24 Standard Library
</footer>

<script id="docs-data" type="application/json">` + safeDocsJSON + `</script>
<script>
(function() {
  "use strict";
  const REPO_URL = ` + mustJSON(repoURL) + `;
  const DOCS = JSON.parse(document.getElementById("docs-data").textContent);
  const BY_ID = Object.create(null);
  DOCS.forEach(d => { BY_ID[d.id] = d; });

  const GROUPS = [
    { key: "overview", label: { en: "Overview", zh: "项目总览", ja: "概要" } },
    { key: "manual-en", label: { en: "Usage Manual (EN)", zh: "使用手册 (English)", ja: "利用マニュアル (EN)" } },
    { key: "manual-zh", label: { en: "Usage Manual (中文)", zh: "使用手册 (简体中文)", ja: "利用マニュアル (中文)" } },
    { key: "engineering", label: { en: "Engineering & Audits", zh: "工程与审计文档", ja: "設計・監査ドキュメント" } },
    { key: "project", label: { en: "Project & Community", zh: "项目与社区规范", ja: "プロジェクト・コミュニティ" } }
  ];

  const UI = {
    en: {
      docs: "Docs",
      search: "Search docs, APIs, CLI flags...",
      pill: "Pure Go 1.24 · 0 External Dependencies · MIT License",
      tagline: "Control Plane for Production AI Agent Tools",
      lead: "The npm + Git + CI/CD infrastructure for multi-agent systems: immutable RFC 8785 ledger, lock-free semantic alias routing, 3-tier zero-trust sandboxes, bounded 3-attempt self-healing, and native MCP & OpenTelemetry.",
      ctaStart: "Get Started →",
      ctaRead: "Read Full Overview",
      startDoc: "manual-en-start",
      overviewDoc: "readme-en",
      qsTitle: "Quick Start in 60 Seconds",
      qsSub: "Single static binary with zero external network dependencies. Choose your topology:",
      archTitle: "Four-Plane Zero-Trust Architecture",
      archSub: "Run as a single binary locally or split cleanly into 6 hardened microservices in production.",
      featTitle: "Enterprise-Grade Capabilities",
      featSub: "Everything needed to govern, isolate, observe, and safely evolve agent tools.",
      statAvail: "Routing Availability",
      statRollback: "Max Rollback MTTR",
      statHeal: "Real Python Self-Heal",
      statCov: "Statement Coverage",
      statFuzz: "Native Go Fuzz Targets",
      statDeps: "Third-Party Go Deps"
    },
    zh: {
      docs: "文档",
      search: "搜索手册、API、CLI 参数...",
      pill: "纯 Go 1.24 · 零外部依赖 · MIT 开源协议",
      tagline: "多智能体生产工具治理与有界自愈控制面",
      lead: "智能体时代的 npm + Git + CI/CD：不可变 RFC 8785 账本、无锁语义别名路由、三级零信任沙盒、最多 3 次有界自愈闭环、原生 MCP 与 OpenTelemetry 可观测。",
      ctaStart: "快速入门 →",
      ctaRead: "查看完整总览",
      startDoc: "manual-zh-start",
      overviewDoc: "readme-zh",
      qsTitle: "60 秒快速启动",
      qsSub: "单一静态二进制，零外网依赖。按需选择部署形态：",
      archTitle: "四平面零信任架构",
      archSub: "本地单二进制一体化运行，生产可无损拆分为六个加固微服务。",
      featTitle: "企业级核心能力",
      featSub: "覆盖智能体工具注册、隔离、观测、审批与有界演进全生命周期。",
      statAvail: "路由可用性 SLA",
      statRollback: "回滚最大耗时",
      statHeal: "真实 Python 自愈",
      statCov: "语句覆盖率",
      statFuzz: "原生 Fuzz 目标",
      statDeps: "第三方 Go 依赖"
    },
    ja: {
      docs: "ドキュメント",
      search: "ドキュメント・API・CLI を検索...",
      pill: "Pure Go 1.24 · 外部依存ゼロ · MIT ライセンス",
      tagline: "本番 AI エージェントツールのコントロールプレーン",
      lead: "マルチエージェント時代の npm + Git + CI/CD：不変 RFC 8785 台帳、ロックフリールーティング、3層サンドボックス、最大3回の有界自己修復、MCP / OpenTelemetry ネイティブ。",
      ctaStart: "はじめる →",
      ctaRead: "概要を読む",
      startDoc: "manual-en-start",
      overviewDoc: "readme-ja",
      qsTitle: "60秒クイックスタート",
      qsSub: "外部依存ゼロの単一静的バイナリ。構成を選択してください：",
      archTitle: "4プレーン・ゼロトラスト構成",
      archSub: "ローカル単一バイナリから本番6マイクロサービス構成まで対応。",
      featTitle: "エンタープライズ機能",
      featSub: "ツールの登録・隔離・監視・承認・自己修復を統合管理。",
      statAvail: "ルーティング可用性",
      statRollback: "最大ロールバック",
      statHeal: "実 Python 自己修復",
      statCov: "ステートメント網羅率",
      statFuzz: "Go Fuzz ターゲット",
      statDeps: "外部 Go 依存数"
    }
  };

  let currentLang = "en";
  try {
    const savedTheme = localStorage.getItem("evo_docs_theme");
    if (savedTheme === "light" || savedTheme === "dark") {
      document.documentElement.setAttribute("data-theme", savedTheme);
    }
    const savedLang = localStorage.getItem("evo_docs_lang");
    if (savedLang && UI[savedLang]) currentLang = savedLang;
  } catch (_) {}

  const elTheme = document.getElementById("themeToggle");
  const elLang = document.getElementById("langSelect");
  const elLanding = document.getElementById("landingView");
  const elDocs = document.getElementById("docsLayout");
  const elSidebar = document.getElementById("sidebar");
  const elBody = document.getElementById("docBody");
  const elSource = document.getElementById("docSource");
  const elEdit = document.getElementById("docEdit");
  const elNav = document.getElementById("docNav");
  const elToc = document.getElementById("tocList");
  const elSearch = document.getElementById("searchInput");
  const elResults = document.getElementById("searchResults");

  function syncThemeIcon() {
    const dark = document.documentElement.getAttribute("data-theme") === "dark";
    elTheme.textContent = dark ? "☀" : "☾";
  }
  syncThemeIcon();

  elTheme.addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", next);
    try { localStorage.setItem("evo_docs_theme", next); } catch (_) {}
    syncThemeIcon();
  });

  function applyLang(lang) {
    currentLang = UI[lang] ? lang : "en";
    elLang.value = currentLang;
    try { localStorage.setItem("evo_docs_lang", currentLang); } catch (_) {}
    const t = UI[currentLang];
    document.getElementById("openDocsBtn").textContent = t.docs;
    elSearch.placeholder = t.search;
    document.getElementById("heroPill").textContent = t.pill;
    document.getElementById("heroTagline").textContent = t.tagline;
    document.getElementById("heroLead").textContent = t.lead;
    const ctaStart = document.getElementById("ctaStart");
    ctaStart.textContent = t.ctaStart;
    ctaStart.href = "#doc=" + t.startDoc;
    const ctaRead = document.getElementById("ctaRead");
    ctaRead.textContent = t.ctaRead;
    ctaRead.href = "#doc=" + t.overviewDoc;
    document.getElementById("qsTitle").textContent = t.qsTitle;
    document.getElementById("qsSub").textContent = t.qsSub;
    document.getElementById("archTitle").textContent = t.archTitle;
    document.getElementById("archSub").textContent = t.archSub;
    document.getElementById("featTitle").textContent = t.featTitle;
    document.getElementById("featSub").textContent = t.featSub;
    document.querySelectorAll("[data-i18n]").forEach(el => {
      const k = el.getAttribute("data-i18n");
      if (t[k]) el.textContent = t[k];
    });
    renderSidebar(activeDocId);
  }

  function renderSidebar(activeId) {
    elSidebar.textContent = "";
    GROUPS.forEach(g => {
      const items = DOCS.filter(d => d.category === g.key);
      if (!items.length) return;
      const box = document.createElement("div");
      box.className = "side-group";
      const title = document.createElement("div");
      title.className = "side-title";
      title.textContent = g.label[currentLang] || g.label.en;
      box.appendChild(title);
      items.forEach(d => {
        const a = document.createElement("a");
        a.className = "side-link" + (d.id === activeId ? " active" : "");
        a.href = "#doc=" + d.id;
        a.textContent = d.title;
        a.addEventListener("click", () => elSidebar.classList.remove("mobile-open"));
        box.appendChild(a);
      });
      elSidebar.appendChild(box);
    });
  }

  let activeDocId = null;

  function showHome() {
    activeDocId = null;
    elLanding.style.display = "block";
    elDocs.classList.remove("active");
    window.scrollTo({ top: 0 });
  }

  function showDoc(id, anchorId) {
    const doc = BY_ID[id] || BY_ID[UI[currentLang].overviewDoc];
    if (!doc) return showHome();
    activeDocId = doc.id;
    elLanding.style.display = "none";
    elDocs.classList.add("active");
    elSource.textContent = doc.source;
    elEdit.href = REPO_URL + "/blob/main/" + doc.source;
    elBody.innerHTML = doc.html;
    renderSidebar(doc.id);

    // Build TOC
    elToc.textContent = "";
    elBody.querySelectorAll("h2, h3").forEach(h => {
      if (!h.id) return;
      const a = document.createElement("a");
      a.href = "#" + h.id;
      a.className = h.tagName === "H3" ? "lvl3" : "";
      a.textContent = h.textContent.replace(/\s*#$/, "").trim();
      a.addEventListener("click", e => {
        e.preventDefault();
        h.scrollIntoView({ behavior: "smooth", block: "start" });
      });
      elToc.appendChild(a);
    });

    // Prev / Next links
    elNav.textContent = "";
    const idx = DOCS.findIndex(d => d.id === doc.id);
    if (idx > 0) {
      const prev = document.createElement("a");
      prev.href = "#doc=" + DOCS[idx - 1].id;
      prev.textContent = "← " + DOCS[idx - 1].title;
      elNav.appendChild(prev);
    } else {
      elNav.appendChild(document.createElement("span"));
    }
    if (idx >= 0 && idx < DOCS.length - 1) {
      const next = document.createElement("a");
      next.href = "#doc=" + DOCS[idx + 1].id;
      next.textContent = DOCS[idx + 1].title + " →";
      elNav.appendChild(next);
    }

    if (anchorId) {
      const target = document.getElementById(anchorId);
      if (target) { target.scrollIntoView({ behavior: "auto", block: "start" }); return; }
    }
    window.scrollTo({ top: 0 });
  }

  function handleHash() {
    const raw = (location.hash || "").replace(/^#/, "");
    if (!raw || raw === "home") { showHome(); return; }
    if (raw.startsWith("doc=")) {
      const params = new URLSearchParams(raw);
      showDoc(params.get("doc"), params.get("h"));
      return;
    }
    // In-page anchor inside currently opened doc
    if (activeDocId) {
      const el = document.getElementById(raw);
      if (el) { el.scrollIntoView({ behavior: "smooth" }); return; }
    }
    showHome();
  }

  window.addEventListener("hashchange", handleHash);
  elLang.addEventListener("change", () => {
    const next = elLang.value;
    applyLang(next);
    if (activeDocId === "readme-en" || activeDocId === "readme-zh" || activeDocId === "readme-ja") {
      location.hash = "#doc=" + UI[next].overviewDoc;
    } else if (activeDocId && activeDocId.startsWith("manual-") && next !== "ja") {
      const suffix = activeDocId.split("-").slice(2).join("-");
      const candidate = "manual-" + next + "-" + suffix;
      if (BY_ID[candidate]) location.hash = "#doc=" + candidate;
    }
  });
  document.getElementById("openDocsBtn").addEventListener("click", () => {
    location.hash = "#doc=" + UI[currentLang].startDoc;
  });
  document.getElementById("menuToggle").addEventListener("click", () => {
    elSidebar.classList.toggle("mobile-open");
  });

  // Quick-start tabs
  document.querySelectorAll(".tab-btn").forEach(btn => {
    btn.addEventListener("click", () => {
      document.querySelectorAll(".tab-btn").forEach(b => b.classList.remove("active"));
      document.querySelectorAll(".tab-panel").forEach(p => p.classList.remove("active"));
      btn.classList.add("active");
      const panel = document.getElementById(btn.getAttribute("data-tab"));
      if (panel) panel.classList.add("active");
    });
  });

  // Delegated Copy buttons
  document.addEventListener("click", e => {
    const btn = e.target.closest("[data-copy]");
    if (!btn) return;
    const card = btn.closest(".code-card");
    const code = card && card.querySelector("code");
    if (!code) return;
    const txt = code.textContent;
    const done = () => {
      const orig = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = orig; }, 1400);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(txt).then(done).catch(() => fallbackCopy(txt, done));
    } else {
      fallbackCopy(txt, done);
    }
  });
  function fallbackCopy(txt, done) {
    const ta = document.createElement("textarea");
    ta.value = txt; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); done(); } catch (_) {}
    document.body.removeChild(ta);
  }

  // Search
  function runSearch(q) {
    const needle = q.trim().toLowerCase();
    if (!needle) { elResults.classList.remove("open"); return; }
    const hits = [];
    for (const d of DOCS) {
      const ti = d.title.toLowerCase().indexOf(needle);
      const bi = d.plain.toLowerCase().indexOf(needle);
      if (ti >= 0 || bi >= 0) {
        let snippet = d.plain.slice(Math.max(0, bi - 32), Math.min(d.plain.length, (bi < 0 ? 0 : bi) + 90));
        hits.push({ doc: d, score: ti >= 0 ? 0 : 1, snippet });
      }
    }
    hits.sort((a, b) => a.score - b.score);
    elResults.textContent = "";
    if (!hits.length) {
      const empty = document.createElement("div");
      empty.className = "search-item";
      empty.textContent = "No matching documents.";
      elResults.appendChild(empty);
    } else {
      hits.slice(0, 8).forEach(h => {
        const a = document.createElement("a");
        a.className = "search-item";
        a.href = "#doc=" + h.doc.id;
        const st = document.createElement("div");
        st.className = "st";
        st.textContent = h.doc.title;
        const sc = document.createElement("span");
        sc.className = "sc";
        sc.textContent = h.doc.source;
        st.appendChild(sc);
        const ss = document.createElement("div");
        ss.className = "ss";
        ss.textContent = h.snippet;
        a.appendChild(st);
        a.appendChild(ss);
        a.addEventListener("click", () => { elResults.classList.remove("open"); elSearch.value = ""; });
        elResults.appendChild(a);
      });
    }
    elResults.classList.add("open");
  }
  elSearch.addEventListener("input", () => runSearch(elSearch.value));
  document.addEventListener("keydown", e => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
      e.preventDefault(); elSearch.focus();
    } else if (e.key === "Escape") {
      elResults.classList.remove("open");
    }
  });
  document.addEventListener("click", e => {
    if (!e.target.closest(".search-wrap")) elResults.classList.remove("open");
  });

  applyLang(currentLang);
  handleHash();
})();
</script>
</body>
</html>
`)
	return b.String()
}

func mustJSON(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		fatalf("marshal %v: %v", v, err)
	}
	return string(b)
}
