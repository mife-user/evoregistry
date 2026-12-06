package schema

import (
	"fmt"
	"net/mail"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
)

var (
	uuidFormatRegex   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	uriSchemeRegex    = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9+.-]*$`)
	rfc3339TimeRegex  = regexp.MustCompile(`^(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?([Zz]|([+-])(\d{2}):(\d{2}))$`)
	hostnameLabelRule = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)
)

// validateFormat 检查 JSON Schema 内置 format 字符串格式（未知 format 按 Draft 2020-12 注解语义放行）。
func validateFormat(format, val string) error {
	switch format {
	case "email":
		if val == "" || strings.ContainsFunc(val, unicode.IsSpace) {
			return fmt.Errorf("invalid email %q", val)
		}
		addr, err := mail.ParseAddress(val)
		if err != nil || addr.Address != val {
			return fmt.Errorf("invalid email %q", val)
		}
		at := strings.LastIndexByte(val, '@')
		if at <= 0 || at >= len(val)-1 || !strings.Contains(val[at+1:], ".") {
			return fmt.Errorf("invalid email %q", val)
		}
	case "uri":
		if val == "" || strings.ContainsFunc(val, unicode.IsSpace) {
			return fmt.Errorf("invalid uri %q", val)
		}
		u, err := url.Parse(val)
		if err != nil || u.Scheme == "" || !uriSchemeRegex.MatchString(u.Scheme) {
			return fmt.Errorf("invalid uri %q", val)
		}
		if u.Host == "" && u.Path == "" && u.Opaque == "" {
			return fmt.Errorf("invalid uri %q", val)
		}
	case "date":
		if len(val) != 10 {
			return fmt.Errorf("invalid date %q", val)
		}
		if _, err := time.Parse("2006-01-02", val); err != nil {
			return fmt.Errorf("invalid date %q: %w", val, err)
		}
	case "date-time":
		norm := strings.ReplaceAll(val, "t", "T")
		norm = strings.ReplaceAll(norm, "z", "Z")
		if _, err := time.Parse(time.RFC3339Nano, norm); err != nil {
			return fmt.Errorf("invalid date-time %q: %w", val, err)
		}
	case "time":
		m := rfc3339TimeRegex.FindStringSubmatch(val)
		if m == nil {
			return fmt.Errorf("invalid time %q", val)
		}
		hh, _ := strconv.Atoi(m[1])
		mm, _ := strconv.Atoi(m[2])
		ss, _ := strconv.Atoi(m[3])
		if hh > 23 || mm > 59 || ss > 60 {
			return fmt.Errorf("invalid time range in %q", val)
		}
		if m[4] != "Z" && m[4] != "z" {
			oh, _ := strconv.Atoi(m[6])
			om, _ := strconv.Atoi(m[7])
			if oh > 23 || om > 59 {
				return fmt.Errorf("invalid time offset in %q", val)
			}
		}
	case "uuid":
		if !uuidFormatRegex.MatchString(val) {
			return fmt.Errorf("invalid uuid %q", val)
		}
	case "ipv4":
		addr, err := netip.ParseAddr(val)
		if err != nil || !addr.Is4() {
			return fmt.Errorf("invalid ipv4 %q", val)
		}
	case "ipv6":
		addr, err := netip.ParseAddr(val)
		if err != nil || !addr.Is6() {
			return fmt.Errorf("invalid ipv6 %q", val)
		}
	case "hostname":
		if !isValidHostname(val) {
			return fmt.Errorf("invalid hostname %q", val)
		}
	}
	return nil
}

func isValidHostname(s string) bool {
	if s == "" {
		return false
	}
	trimmed := strings.TrimSuffix(s, ".")
	if trimmed == "" || len(trimmed) > 253 {
		return false
	}
	labels := strings.Split(trimmed, ".")
	for _, lbl := range labels {
		if len(lbl) == 0 || len(lbl) > 63 || !hostnameLabelRule.MatchString(lbl) {
			return false
		}
	}
	return true
}
