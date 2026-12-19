package hash

import (
	"encoding/json"
	"math"
	"strings"
	"testing"

	v1 "github.com/evoregistry/evoregistry/pkg/api/v1"
)

func TestCanonicalJSONKeyOrderInvariance(t *testing.T) {
	a := map[string]any{
		"b": 2,
		"a": map[string]any{"z": true, "m": "hello"},
	}
	b := map[string]any{
		"a": map[string]any{"m": "hello", "z": true},
		"b": 2,
	}

	ca, err := CanonicalJSON(a)
	if err != nil {
		t.Fatalf("canonical a failed: %v", err)
	}
	cb, err := CanonicalJSON(b)
	if err != nil {
		t.Fatalf("canonical b failed: %v", err)
	}
	if string(ca) != string(cb) {
		t.Fatalf("expected identical canonical json, got %s vs %s", ca, cb)
	}
}

func TestComputeToolHashSensitivity(t *testing.T) {
	fp := v1.RuntimeFingerprint{BaseImage: "python:3.11-slim", TimeoutMS: 5000, MemoryLimitMB: 256}
	sec := v1.SecurityManifest{EgressAllowlist: []string{"^https://api\\.sec\\.gov/.*"}}
	contract := v1.ContractSpec{
		InputSchema:  map[string]any{"type": "object", "required": []string{"ticker"}},
		OutputSchema: map[string]any{"type": "object", "required": []string{"revenue_usd"}},
	}
	sig, err := ComputeSchemaFingerprint(contract.InputSchema, contract.OutputSchema)
	if err != nil {
		t.Fatalf("schema fingerprint error: %v", err)
	}
	contract.SchemaFingerprint = sig

	h1, err := ComputeToolHash(v1.SideEffectReadOnly, fp, sec, contract, v1.ToolPayload{
		Entrypoint: "main:execute",
		SourceCode: "def execute(p): return {'revenue_usd': 1}",
	})
	if err != nil {
		t.Fatalf("hash1 failed: %v", err)
	}

	h2, err := ComputeToolHash(v1.SideEffectReadOnly, fp, sec, contract, v1.ToolPayload{
		Entrypoint: "main:execute",
		SourceCode: "def execute(p): return {'revenue_usd': 2}",
	})
	if err != nil {
		t.Fatalf("hash2 failed: %v", err)
	}

	if h1 == h2 {
		t.Fatalf("expected different hashes when source code changes, got same %s", h1)
	}
}

func TestCanonicalJSONRFC8785Compliance(t *testing.T) {
	// 1. 禁用 HTML 转义 (< > &)
	got, err := CanonicalJSON(map[string]any{"html": "<script>&</script>"})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"html":"<script>&</script>"}` {
		t.Fatalf("expected unescaped HTML chars per RFC 8785, got %s", string(got))
	}

	// 2. 数值字面量规整（ES6 Number.prototype.toString / RFC 8785 §3.2.2.3）
	vectors := [][2]string{
		{"0", "0"},
		{"-0.0", "0"},
		{"1.0", "1"},
		{"1.00", "1"},
		{"1e0", "1"},
		{"1e2", "100"},
		{"1e20", "100000000000000000000"},
		{"1e21", "1e+21"},
		{"0.000001", "0.000001"},
		{"0.0000001", "1e-7"},
		{"1e-6", "0.000001"},
		{"1e-7", "1e-7"},
		{"333333333.33333329", "333333333.3333333"},
		{"1e30", "1e+30"},
		{"4.50", "4.5"},
		{"2e-3", "0.002"},
		{"0.000000000000000000000000001", "1e-27"},
	}
	for _, tc := range vectors {
		out, err := CanonicalJSON(json.Number(tc[0]))
		if err != nil {
			t.Fatalf("CanonicalJSON(%s) failed: %v", tc[0], err)
		}
		if string(out) != tc[1] {
			t.Fatalf("CanonicalJSON(%s) = %s, want %s", tc[0], string(out), tc[1])
		}
	}

	// 3. UTF-16 码元顺序（U+1F600 代理对 0xD83D 必须排在 U+E000 之前）
	u16, err := CanonicalJSON(map[string]any{
		"\uE000":      1,
		"\U0001F600":  2,
	})
	if err != nil {
		t.Fatal(err)
	}
	wantU16 := "{\"😀\":2,\"\uE000\":1}"
	if string(u16) != wantU16 {
		t.Fatalf("UTF-16 key sort mismatch: got %q want %q", string(u16), wantU16)
	}

	// 4. 控制字符转义
	ctrl, err := CanonicalJSON("\b\f\n\r\t\x00\x1f")
	if err != nil {
		t.Fatal(err)
	}
	if string(ctrl) != `"\b\f\n\r\t\u0000\u001f"` {
		t.Fatalf("control char escaping mismatch: %s", string(ctrl))
	}

	// 5. 非法 UTF-8 / NaN / Inf / 超深嵌套必须拒绝
	if _, err := CanonicalJSON(string([]byte{0xff, 0xfe})); err == nil {
		t.Fatal("expected invalid UTF-8 string rejected")
	}
	if _, err := CanonicalJSON(map[string]any{string([]byte{0xff}): 1}); err == nil {
		t.Fatal("expected invalid UTF-8 map key rejected")
	}
	if _, err := CanonicalJSON(json.RawMessage(`"` + string([]byte{0xff}) + `"`)); err == nil {
		t.Fatal("expected invalid UTF-8 json.RawMessage rejected")
	}
	if _, err := CanonicalJSON(math.NaN()); err == nil {
		t.Fatal("expected NaN rejected")
	}
	if _, err := CanonicalJSON(math.Inf(1)); err == nil {
		t.Fatal("expected +Inf rejected")
	}
	// 普通二进制 []byte 允许 base64 编码
	if b, err := CanonicalJSON([]byte{0xff, 0xfe}); err != nil || !strings.HasPrefix(string(b), `"`) {
		t.Fatalf("expected binary []byte allowed via base64, got b=%q err=%v", string(b), err)
	}
	// 深度 > 128 拒绝
	deep := map[string]any{"leaf": 1}
	for i := 0; i < 135; i++ {
		deep = map[string]any{"n": deep}
	}
	if _, err := CanonicalJSON(deep); err == nil {
		t.Fatal("expected depth > 128 rejected")
	}

	// 6. 循环指针引用必须报错而非栈溢出崩溃
	type cycNode struct {
		Next *cycNode
	}
	c := &cycNode{}
	c.Next = c
	if _, err := CanonicalJSON(c); err == nil {
		t.Fatal("expected cyclic pointer rejected")
	}

	// 7. json.RawMessage 重复键与孤立代理拒绝
	if _, err := CanonicalJSON(json.RawMessage(`{"a":1,"a":2}`)); err == nil {
		t.Fatal("expected duplicate key in json.RawMessage rejected")
	}
	if _, err := CanonicalJSON(json.RawMessage(`"\ud800"`)); err == nil {
		t.Fatal("expected lone high surrogate rejected")
	}
	if _, err := CanonicalJSON(json.RawMessage(`"\udc00"`)); err == nil {
		t.Fatal("expected lone low surrogate rejected")
	}
	if out, err := CanonicalJSON(json.RawMessage(`"\uD83D\uDE00"`)); err != nil || string(out) != `"😀"` {
		t.Fatalf("expected valid surrogate pair accepted, got out=%q err=%v", string(out), err)
	}

	// 8. 数值下溢规整为 0，上溢拒绝
	if out, err := CanonicalJSON(json.Number("1e-400")); err != nil || string(out) != "0" {
		t.Fatalf("expected underflow 1e-400 normalized to 0, got out=%q err=%v", string(out), err)
	}
	if _, err := CanonicalJSON(json.Number("1e400")); err == nil {
		t.Fatal("expected overflow 1e400 rejected")
	}

	// 9. json:"-" 字段应跳过校验
	type withIgnored struct {
		Name string  `json:"name"`
		Skip float64 `json:"-"`
	}
	if out, err := CanonicalJSON(withIgnored{Name: "ok", Skip: math.NaN()}); err != nil || string(out) != `{"name":"ok"}` {
		t.Fatalf("expected json:\"-\" field skipped, got out=%q err=%v", string(out), err)
	}
}
