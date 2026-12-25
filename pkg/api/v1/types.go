package v1

import "time"

// SideEffectLevel 定义工具的副作用安全等级，决定沙盒回放与影子流量策略。
type SideEffectLevel string

const (
	SideEffectReadOnly        SideEffectLevel = "read_only"
	SideEffectIdempotentWrite SideEffectLevel = "idempotent_write"
	SideEffectNonIdempotent   SideEffectLevel = "non_idempotent"
)

// ActorRole 标识制品提交主体，用于权限与契约双锁校验。
type ActorRole string

const (
	ActorHuman  ActorRole = "human"
	ActorDarwin ActorRole = "darwin"
	ActorSystem ActorRole = "system"
)

// RuntimeFingerprint 锁定执行环境指纹，杜绝环境漂移。
type RuntimeFingerprint struct {
	BaseImage     string `json:"base_image"`
	LockfileType  string `json:"lockfile_type"`
	LockfileHash  string `json:"lockfile_hash"`
	TimeoutMS     int    `json:"timeout_ms"`
	MemoryLimitMB int    `json:"memory_limit_mb"`
}

const (
	FSModeReadOnly  = "ro"
	FSModeReadWrite = "rw"
)

// FSAllowRule 声明单个受控宿主机目录白名单条目，通过逻辑别名跨平台/跨容器解耦物理路径。
type FSAllowRule struct {
	Alias string `json:"alias"`
	Path  string `json:"path"`
	Mode  string `json:"mode"` // "ro" | "rw"
}

// SecurityManifest 声明最小权限出向白名单、文件系统白名单与禁令清单。
type SecurityManifest struct {
	EgressAllowlist   []string      `json:"egress_allowlist"`
	FSAllowlist       []FSAllowRule `json:"fs_allowlist,omitempty"`
	ForbiddenSyscalls []string      `json:"forbidden_syscalls"`
}

// ContractSpec 定义工具的输入输出 JSON Schema 契约及指纹。
type ContractSpec struct {
	SchemaFingerprint string         `json:"schema_fingerprint"`
	InputSchema       map[string]any `json:"input_schema"`
	OutputSchema      map[string]any `json:"output_schema"`
}

// ToolPayload 存放原子工具入口与可执行源码。
type ToolPayload struct {
	Entrypoint string `json:"entrypoint"`
	SourceCode string `json:"source_code"`
}

// ToolArtifact 表示内容寻址的不可变原子工具制品。
type ToolArtifact struct {
	ContentHash        string             `json:"content_hash"`
	Name               string             `json:"name"`
	Description        string             `json:"description,omitempty"`
	ParentHash         string             `json:"parent_hash,omitempty"`
	CreatedBy          string             `json:"created_by"`
	ActorRole          ActorRole          `json:"actor_role"`
	CreatedAt          time.Time          `json:"created_at"`
	SideEffectLevel    SideEffectLevel    `json:"side_effect_level"`
	RuntimeFingerprint RuntimeFingerprint `json:"runtime_fingerprint"`
	SecurityManifest   SecurityManifest   `json:"security_manifest"`
	Contract           ContractSpec       `json:"contract"`
	Payload            ToolPayload        `json:"payload"`
}

// SkillFailurePolicy 定义 Skill DAG 节点失败时的降级与传播策略。
type SkillFailurePolicy string

const (
	SkillFailureFailFast      SkillFailurePolicy = "fail_fast"
	SkillFailureFallbackValue SkillFailurePolicy = "fallback_value"
	SkillFailureSkip          SkillFailurePolicy = "skip"
	SkillFailureContinue      SkillFailurePolicy = "continue"
)

// SkillNode 定义复合技能 DAG 中的单个执行节点（强制引用 @Alias）。
type SkillNode struct {
	ID             string             `json:"id"`
	ToolRef        string             `json:"tool_ref"`
	DependsOn      []string           `json:"depends_on,omitempty"`
	TimeoutMS      int                `json:"timeout_ms,omitempty"`
	InputMapping   map[string]string  `json:"input_mapping,omitempty"`
	OnFailure      SkillFailurePolicy `json:"on_failure,omitempty"`
	FallbackOutput map[string]any     `json:"fallback_output,omitempty"`
}

// SkillSpec 定义不包含业务代码的复合编排蓝图。
type SkillSpec struct {
	Name          string            `json:"name"`
	Description   string            `json:"description,omitempty"`
	ContentHash   string            `json:"content_hash"`
	TimeoutMS     int               `json:"timeout_ms,omitempty"`
	Nodes         []SkillNode       `json:"nodes"`
	OutputMapping map[string]string `json:"output_mapping,omitempty"`
}

// Attestation 记录安全审计或沙盒回放的不可篡改签名证明。
type Attestation struct {
	ID          string         `json:"id"`
	ContentHash string         `json:"content_hash"`
	Stage       string         `json:"stage"`   // security_gateway | sandbox_runner
	Verdict     string         `json:"verdict"` // passed | rejected | failed
	Summary     string         `json:"summary"`
	Details     map[string]any `json:"details,omitempty"`
	IssuedBy    string         `json:"issued_by"`
	IssuedAt    time.Time      `json:"issued_at"`
}

// AliasRoute 定义语义别名到内容哈希的动态路由规则。
type AliasRoute struct {
	AliasURI      string          `json:"alias_uri"`
	ToolName      string          `json:"tool_name"`
	PrimaryHash   string          `json:"primary_hash"`
	CandidateHash string          `json:"candidate_hash,omitempty"`
	FallbackHash  string          `json:"fallback_hash,omitempty"`
	Mode          string          `json:"mode"` // direct | shadow_mirror | canary_split | probation | quarantined_open
	CanaryWeight  int             `json:"canary_weight"`
	SideEffect    SideEffectLevel `json:"side_effect_level"`
	Version       int64           `json:"version"`
	UpdatedAt     time.Time       `json:"updated_at"`
}

// HTTPExchange 记录受控出向代理捕获的外部依赖异常交互样本。
type HTTPExchange struct {
	RequestMethod      string            `json:"request_method"`
	RequestURL         string            `json:"request_url"`
	RequestHeaders     map[string]string `json:"request_headers,omitempty"`
	ResponseStatus     int               `json:"response_status"`
	ResponseBodySample string            `json:"response_body_sample"`
}

// ForensicSnapshot 记录脱敏后的真实生产崩溃案发现场。
type ForensicSnapshot struct {
	IncidentID     string         `json:"incident_id"`
	ToolName       string         `json:"tool_name"`
	FailedHash     string         `json:"failed_hash"`
	ErrorSignature string         `json:"error_signature"`
	InputPayload   map[string]any `json:"input_payload"`
	ErrorType      string         `json:"error_type"`
	StackTrace     string         `json:"stack_trace"`
	HTTPExchange   *HTTPExchange  `json:"http_exchange,omitempty"`
	CapturedAt     time.Time      `json:"captured_at"`
}

// EvolutionRun 跟踪一次达尔文有界自愈工单及其重试状态。
type EvolutionRun struct {
	RunID             string    `json:"run_id"`
	LockKey           string    `json:"lock_key"`
	ToolName          string    `json:"tool_name"`
	AliasURI          string    `json:"alias_uri"`
	ParentHash        string    `json:"parent_hash"`
	SnapshotID        string    `json:"snapshot_id"`
	State             string    `json:"state"` // open | mutating | verifying | promoted | quarantined
	AttemptCount      int       `json:"attempt_count"`
	CandidateHashes   []string  `json:"candidate_hashes"`
	ProcessedEventIDs []string  `json:"processed_event_ids,omitempty"`
	LastFeedback      string    `json:"last_feedback,omitempty"`
	Version           int64     `json:"version,omitempty"`
	CreatedAt         time.Time `json:"created_at"`
	UpdatedAt         time.Time `json:"updated_at"`
}

// VCRCassette 持久化存储写操作工具的脱敏外部 HTTP 录制桩。
type VCRCassette struct {
	Key             string              `json:"key"`
	ToolName        string              `json:"tool_name,omitempty"`
	ContentHash     string              `json:"content_hash,omitempty"`
	Method          string              `json:"method"`
	URL             string              `json:"url"`
	StatusCode      int                 `json:"status_code"`
	RequestHeaders  map[string]string   `json:"request_headers,omitempty"`
	ResponseHeaders map[string][]string `json:"response_headers,omitempty"`
	ResponseBodyB64 string              `json:"response_body_b64,omitempty"`
	RecordedAt      time.Time           `json:"recorded_at"`
}

// ApprovalRequest 表示写操作工具上线或熔断路由解封的人工审批工单。
type ApprovalRequest struct {
	ID          string     `json:"id"`
	ToolName    string     `json:"tool_name"`
	AliasURI    string     `json:"alias_uri"`
	TargetHash  string     `json:"target_hash"`
	Action      string     `json:"action"` // promote_write_tool | unquarantine
	Status      string     `json:"status"` // pending | approved | rejected
	RequestedBy string     `json:"requested_by"`
	ReviewedBy  string     `json:"reviewed_by,omitempty"`
	Reason      string     `json:"reason,omitempty"`
	Comment     string     `json:"comment,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	ReviewedAt  *time.Time `json:"reviewed_at,omitempty"`
}
