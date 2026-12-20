package pgwire

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPort              = "5432"
	defaultConnectTimeout    = 10 * time.Second
	maxConnectTimeoutSeconds = 86400
	defaultAppName           = "evoregistry"
)

// Config 描述解析后的 PostgreSQL 连接配置。
type Config struct {
	Host            string
	HostAddr        string
	Port            string
	User            string
	Password        string
	Database        string
	SSLMode         string // disable | require | verify-ca | verify-full (默认 verify-full)
	SSLRootCert     string
	ConnectTimeout  time.Duration
	ApplicationName string
	SearchPath      string
}

// Address 返回 host:port 形式的目标拨号地址（优先使用 HostAddr）。
func (c Config) Address() string {
	target := strings.TrimSpace(c.HostAddr)
	if target == "" {
		target = c.Host
	}
	return net.JoinHostPort(strings.TrimSuffix(strings.TrimPrefix(target, "["), "]"), c.Port)
}

// ParseDSN 解析 URI（postgres:// / postgresql://）或 libpq 键值格式的 PostgreSQL DSN。
// 为防止敏感凭证泄露，返回的任何错误均不包含密码明文。
func ParseDSN(dsn string) (Config, error) {
	trimmed := strings.TrimSpace(dsn)
	if trimmed == "" {
		return Config{}, errors.New("postgres dsn is empty")
	}

	cfg := Config{
		Host:            "127.0.0.1",
		Port:            defaultPort,
		Database:        "postgres",
		SSLMode:         "verify-full",
		ConnectTimeout:  defaultConnectTimeout,
		ApplicationName: defaultAppName,
	}

	if strings.HasPrefix(trimmed, "postgres://") || strings.HasPrefix(trimmed, "postgresql://") {
		if err := parseURI(trimmed, &cfg); err != nil {
			return Config{}, err
		}
	} else {
		if err := parseKeyValue(trimmed, &cfg); err != nil {
			return Config{}, err
		}
	}

	cfg.Host = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(cfg.Host), "["), "]")
	if cfg.Host == "" {
		cfg.Host = "127.0.0.1"
	}
	cfg.HostAddr = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(cfg.HostAddr), "["), "]")
	cfg.Port = strings.TrimSpace(cfg.Port)
	if cfg.Port == "" {
		cfg.Port = defaultPort
	}
	portNum, err := strconv.Atoi(cfg.Port)
	if err != nil || strconv.Itoa(portNum) != cfg.Port || portNum <= 0 || portNum > 65535 {
		return Config{}, fmt.Errorf("invalid postgres port %q", cfg.Port)
	}
	if strings.TrimSpace(cfg.User) == "" {
		return Config{}, errors.New("postgres user is required")
	}
	if strings.TrimSpace(cfg.Database) == "" {
		cfg.Database = cfg.User
	}

	cfg.SSLMode = strings.ToLower(strings.TrimSpace(cfg.SSLMode))
	switch cfg.SSLMode {
	case "", "verify-full":
		cfg.SSLMode = "verify-full"
	case "prefer":
		return Config{}, errors.New("postgres sslmode=prefer is disabled to prevent SSL stripping downgrade; use verify-full, verify-ca, require, or explicit disable")
	case "disable", "require", "verify-ca":
	default:
		return Config{}, fmt.Errorf("unsupported postgres sslmode %q", cfg.SSLMode)
	}
	for _, field := range []struct{ name, val string }{
		{"host", cfg.Host},
		{"hostaddr", cfg.HostAddr},
		{"user", cfg.User},
		{"password", cfg.Password},
		{"database", cfg.Database},
		{"sslrootcert", cfg.SSLRootCert},
		{"application_name", cfg.ApplicationName},
		{"search_path", cfg.SearchPath},
	} {
		if strings.ContainsRune(field.val, 0) {
			return Config{}, fmt.Errorf("postgres %s must not contain NUL byte", field.name)
		}
	}
	if cfg.SearchPath != "" {
		normalized, err := validateSearchPath(cfg.SearchPath)
		if err != nil {
			return Config{}, err
		}
		cfg.SearchPath = normalized
	}
	if cfg.ConnectTimeout <= 0 {
		cfg.ConnectTimeout = defaultConnectTimeout
	}
	if strings.TrimSpace(cfg.ApplicationName) == "" {
		cfg.ApplicationName = defaultAppName
	}
	return cfg, nil
}

func parseURI(raw string, cfg *Config) error {
	u, err := url.Parse(raw)
	if err != nil {
		return errors.New("invalid postgres uri dsn")
	}
	if u.User != nil {
		cfg.User = u.User.Username()
		if pw, ok := u.User.Password(); ok {
			cfg.Password = pw
		}
	}
	if u.Host != "" {
		host := u.Hostname()
		port := u.Port()
		if host != "" {
			cfg.Host = host
		}
		if port != "" {
			cfg.Port = port
		}
	}
	db := strings.TrimPrefix(u.Path, "/")
	if db != "" {
		cfg.Database = db
	}
	q, qErr := url.ParseQuery(u.RawQuery)
	if qErr != nil {
		return errors.New("invalid postgres uri query")
	}
	keys := make([]string, 0, len(q))
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, key := range keys {
		vals := q[key]
		if len(vals) == 0 {
			continue
		}
		if err := applyOption(cfg, key, vals[len(vals)-1]); err != nil {
			return err
		}
	}
	return nil
}

func parseKeyValue(raw string, cfg *Config) error {
	pairs, err := splitLibpqPairs(raw)
	if err != nil {
		return err
	}
	for _, kv := range pairs {
		if err := applyOption(cfg, kv.key, kv.val); err != nil {
			return err
		}
	}
	return nil
}

type kvPair struct {
	key string
	val string
}

func splitLibpqPairs(raw string) ([]kvPair, error) {
	var out []kvPair
	i := 0
	n := len(raw)
	for i < n {
		for i < n && (raw[i] == ' ' || raw[i] == '\t' || raw[i] == '\r' || raw[i] == '\n') {
			i++
		}
		if i >= n {
			break
		}
		eq := strings.IndexByte(raw[i:], '=')
		if eq <= 0 {
			return nil, errors.New("invalid libpq dsn key=value syntax")
		}
		key := raw[i : i+eq]
		if strings.ContainsAny(key, " \t\r\n") {
			return nil, errors.New("invalid libpq dsn key syntax: unexpected whitespace")
		}
		key = strings.TrimSpace(key)
		i += eq + 1
		for i < n && (raw[i] == ' ' || raw[i] == '\t') {
			i++
		}
		var val string
		if i < n && raw[i] == '\'' {
			i++
			var b strings.Builder
			closed := false
			for i < n {
				ch := raw[i]
				if ch == '\\' && i+1 < n {
					i++
					b.WriteByte(raw[i])
					i++
					continue
				}
				if ch == '\'' {
					i++
					closed = true
					break
				}
				b.WriteByte(ch)
				i++
			}
			if !closed {
				return nil, fmt.Errorf("unterminated quoted value for key %q", key)
			}
			if i < n && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' {
				return nil, fmt.Errorf("invalid libpq dsn: expected whitespace after quoted value for key %q", key)
			}
			val = b.String()
		} else {
			start := i
			for i < n && raw[i] != ' ' && raw[i] != '\t' && raw[i] != '\r' && raw[i] != '\n' {
				i++
			}
			val = raw[start:i]
		}
		out = append(out, kvPair{key: key, val: val})
	}
	return out, nil
}

func applyOption(cfg *Config, key, val string) error {
	lk := strings.ToLower(strings.TrimSpace(key))
	switch lk {
	case "host":
		cfg.Host = val
	case "hostaddr":
		cfg.HostAddr = val
	case "port":
		cfg.Port = val
	case "user":
		cfg.User = val
	case "password":
		cfg.Password = val
	case "dbname", "database":
		cfg.Database = val
	case "sslmode":
		cfg.SSLMode = val
	case "sslrootcert":
		cfg.SSLRootCert = val
	case "connect_timeout":
		sec, err := strconv.Atoi(val)
		if err != nil || sec < 0 || sec > maxConnectTimeoutSeconds {
			return fmt.Errorf("invalid connect_timeout %q (expected 0..%d seconds)", val, maxConnectTimeoutSeconds)
		}
		if sec == 0 {
			cfg.ConnectTimeout = defaultConnectTimeout
		} else {
			cfg.ConnectTimeout = time.Duration(sec) * time.Second
		}
	case "channel_binding":
		cb := strings.ToLower(strings.TrimSpace(val))
		switch cb {
		case "", "disable", "prefer":
		default:
			return fmt.Errorf("unsupported postgres channel_binding %q", val)
		}
	case "application_name":
		cfg.ApplicationName = val
	case "search_path":
		cfg.SearchPath = val
	default:
		if strings.HasPrefix(lk, "ssl") || lk == "options" || lk == "require_auth" || lk == "krbsrvname" || lk == "gssencmode" {
			return fmt.Errorf("unsupported postgres security option %q", lk)
		}
	}
	return nil
}

func validateSearchPath(sp string) (string, error) {
	parts := strings.Split(sp, ",")
	if len(parts) == 0 {
		return "", errors.New("invalid postgres search_path")
	}
	cleaned := make([]string, 0, len(parts))
	for _, raw := range parts {
		ident := strings.Trim(raw, " \t")
		if ident == "" {
			return "", fmt.Errorf("invalid postgres search_path %q: empty identifier", sp)
		}
		if ident == "$user" {
			cleaned = append(cleaned, ident)
			continue
		}
		for i := 0; i < len(ident); i++ {
			ch := ident[i]
			isAlpha := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || ch == '_'
			isDigit := ch >= '0' && ch <= '9'
			if i == 0 && !isAlpha {
				return "", fmt.Errorf("invalid postgres search_path identifier %q", ident)
			}
			if !isAlpha && !isDigit {
				return "", fmt.Errorf("invalid postgres search_path identifier %q", ident)
			}
		}
		cleaned = append(cleaned, ident)
	}
	return strings.Join(cleaned, ","), nil
}
