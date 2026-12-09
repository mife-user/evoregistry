package pgwire

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	defaultPort           = "5432"
	defaultConnectTimeout = 10 * time.Second
	defaultAppName        = "evoregistry"
)

// Config 描述解析后的 PostgreSQL 连接配置。
type Config struct {
	Host            string
	Port            string
	User            string
	Password        string
	Database        string
	SSLMode         string // disable | prefer | require | verify-ca | verify-full
	SSLRootCert     string
	ConnectTimeout  time.Duration
	ApplicationName string
	SearchPath      string
}

// Address 返回 host:port 形式的目标地址。
func (c Config) Address() string {
	return net.JoinHostPort(c.Host, c.Port)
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
		SSLMode:         "prefer",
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

	if strings.TrimSpace(cfg.Host) == "" {
		cfg.Host = "127.0.0.1"
	}
	if strings.TrimSpace(cfg.Port) == "" {
		cfg.Port = defaultPort
	}
	portNum, err := strconv.Atoi(cfg.Port)
	if err != nil || portNum <= 0 || portNum > 65535 {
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
	case "", "prefer":
		cfg.SSLMode = "prefer"
	case "disable", "require", "verify-ca", "verify-full":
	default:
		return Config{}, fmt.Errorf("unsupported postgres sslmode %q", cfg.SSLMode)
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
	q := u.Query()
	for key, vals := range q {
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
		key := strings.TrimSpace(raw[i : i+eq])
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
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "host", "hostaddr":
		cfg.Host = val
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
		if err != nil || sec < 0 {
			return fmt.Errorf("invalid connect_timeout %q", val)
		}
		if sec > 0 {
			cfg.ConnectTimeout = time.Duration(sec) * time.Second
		}
	case "application_name":
		cfg.ApplicationName = val
	case "search_path":
		cfg.SearchPath = val
	}
	return nil
}
