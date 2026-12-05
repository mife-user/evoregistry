package egress

import (
	"fmt"
	"io"
	"net/http"
	"regexp"
	"sync"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

// VCRStore 为 idempotent_write / non_idempotent 工具在沙盒回放时提供外部 HTTP 响应录制与桩化，避免产生真实写副作用。
type VCRStore struct {
	mu      sync.RWMutex
	records map[string]v1.HTTPExchange
}

func NewVCRStore() *VCRStore {
	return &VCRStore{records: make(map[string]v1.HTTPExchange)}
}

func (v *VCRStore) Record(key string, ex v1.HTTPExchange) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.records[key] = ex
}

func (v *VCRStore) Lookup(key string) (v1.HTTPExchange, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	ex, ok := v.records[key]
	return ex, ok
}

// ValidateEgressURL 作为 L2 零信任网络层核心校验函数，在真实发起出向连接前校验目标 URL 是否匹配白名单。
func ValidateEgressURL(rawURL string, allowlist []string) error {
	if len(allowlist) == 0 {
		return fmt.Errorf("egress denied: empty allowlist blocks %q", rawURL)
	}
	for _, pattern := range allowlist {
		re, err := regexp.Compile(pattern)
		if err != nil {
			continue
		}
		if re.MatchString(rawURL) {
			return nil
		}
	}
	return fmt.Errorf("egress denied: url %q does not match any security_manifest allowlist rule", rawURL)
}

// ControlledProxy 封装受控 HTTP 客户端与代理能力：强控白名单、捕获异常响应报文、支持写操作 VCR 回放。
type ControlledProxy struct {
	client *http.Client
	vcr    *VCRStore
}

func NewControlledProxy(vcr *VCRStore) *ControlledProxy {
	if vcr == nil {
		vcr = NewVCRStore()
	}
	return &ControlledProxy{
		client: &http.Client{},
		vcr:    vcr,
	}
}

// Do 执行受控外部请求；当 replayVCR 为 true 且工具非只读时，直接返回录制的桩响应，杜绝测试污染外部系统。
func (p *ControlledProxy) Do(req *http.Request, allowlist []string, sideEffect v1.SideEffectLevel, replayVCR bool) (*v1.HTTPExchange, error) {
	rawURL := req.URL.String()
	if err := ValidateEgressURL(rawURL, allowlist); err != nil {
		return nil, err
	}

	vcrKey := req.Method + " " + rawURL
	if replayVCR && sideEffect != v1.SideEffectReadOnly {
		if stub, ok := p.vcr.Lookup(vcrKey); ok {
			cp := stub
			return &cp, nil
		}
		return nil, fmt.Errorf("vcr stub required for %s tool on %s (side-effect protection)", sideEffect, vcrKey)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	bodyBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 16*1024))
	ex := &v1.HTTPExchange{
		RequestMethod:      req.Method,
		RequestURL:         rawURL,
		ResponseStatus:     resp.StatusCode,
		ResponseBodySample: string(bodyBytes),
	}
	return ex, nil
}
