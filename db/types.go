package db

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"ganigeorgiev.com/pocketbase/pocketbase/core"
)

const AdminUsername = "IMTREX"

const (
	AdminSocketFileName     = ".imtrex-admin.sock"
	lockFileName            = ".imtrex.lock"
	adminSocketFileName     = AdminSocketFileName
	dataDBFileName          = "data.db"
	auxiliaryDBFileName     = "auxiliary.db"
	maxAdminRequestBytes    = 16 << 10
	adminRequestTimeout     = 5 * time.Second
	walWarnThresholdBytes   = 256 << 20
	defaultWALCheckInterval = time.Minute
	auditLogRetentionDays   = 7

	MaxCompanyScopeRawRunes   = 1024
	MaxCompanyScopeValueRunes = 1024
	MaxTaskAssetMutationCount = 100
	MaxTaskAssetSummaryRunes  = 500
	defaultTaskAssetSource    = "system"
	manualTaskScopeSummary    = "added by hand by the user on the test assets page"
	malformedIPAssetsSampled  = 5

	KindBegin   = "begin"
	KindGoal    = "goal"
	KindIntent  = "intent"
	KindFact    = "fact"
	KindFinding = "finding"
	KindHint    = "hint"
	KindDigest  = "digest"

	StateDigestActive     = "active"
	StateDigestSuperseded = "superseded"
	StateOrigin           = "origin"
	StateIntentDeleted    = "deleted"

	RelSpawns      = "spawns"
	RelDerivedFrom = "derived_from"
	RelYields      = "yields"
	RelProves      = "proves"
	RelCovers      = "covers"

	IntentLeaseHeartbeat = 15 * time.Second
	IntentLeaseTTL       = 90 * time.Second

	maxShadowLessonCueRunes       = 500
	maxShadowLessonSummaryRunes   = 2000
	DreamerDefaultDailyAttemptCap = 12
	DreamerDefaultDailyTokenCap   = 100000

	TaskModeGoal     = "goal"
	TaskModeCoverage = "coverage"

	CoverageStatusExamined   = "examined"
	CoverageStatusRuledOut   = "ruled_out"
	CoverageStatusOpen       = "open"
	CoverageStatusVulnerable = "vulnerable"
	CoverageStatusWaived     = "waived"
	CoverageStatusOutOfScope = "out_of_scope"

	FrontierStatusOpen       = "open"
	FrontierStatusInProgress = "in_progress"
	FrontierStatusVerified   = "verified"
	FrontierStatusVulnerable = "vulnerable"
	FrontierStatusOutOfScope = "out_of_scope"
	FrontierStatusWaived     = "waived"

	defaultLogFlushInterval  = 500 * time.Millisecond
	defaultLogBatchSize      = 100
	defaultLogRetentionLimit = 10000
)

var (
	ErrAlreadyLocked        = errors.New("pb_data is already locked")
	ErrUnsafeDataDir        = errors.New("unsafe pb_data directory")
	ErrAdminOperationDenied = errors.New("admin operation is not allowed")
	ErrAdminInvalidRequest  = errors.New("invalid admin request")
	ErrAdminRequestTooLarge = errors.New("admin request exceeds 16 KiB limit")
	ErrAdminUnavailable     = errors.New("admin operation is unavailable")

	ErrCompanyNameConflict    = errors.New("company name already exists")
	ErrCompanyNotFound        = errors.New("company not found")
	ErrAssetIPInvalid         = errors.New("invalid asset ip")
	ErrTaskAssetInvalid       = errors.New("invalid task asset association")
	ErrTaskAssetTaskNotFound  = errors.New("task not found")
	ErrTaskAssetAssetNotFound = errors.New("asset not found")

	ErrIntentStateConflict     = errors.New("intent state changed concurrently")
	ErrCoverageInvalid         = errors.New("invalid coverage entry")
	ErrDreamerRevisionConflict = errors.New("dreamer settings revision conflict")
	ErrDreamerSettingsInvalid  = errors.New("invalid dreamer settings")
	ErrDreamerTaskNotFound     = errors.New("dreamer task not found")
)

var (
	DefaultCoverageRiskClasses = []string{
		"injection",
		"cross_site_scripting",
		"authentication",
		"authorization",
		"session_management",
		"input_validation",
		"file_upload",
		"ssrf",
		"deserialization",
		"business_logic",
		"information_disclosure",
	}
	DefaultCoverageActors = []string{"unauthenticated", "authenticated", "admin"}
)

var defaultBusyRetryDelays = []time.Duration{
	25 * time.Millisecond,
	75 * time.Millisecond,
	200 * time.Millisecond,
}

type AdminOperation string

const (
	AdminBackup          AdminOperation = "backup"
	AdminResetPassword   AdminOperation = "reset-password"
	AdminSuperuserUpsert AdminOperation = "superuser-upsert"
	AdminUserCreate      AdminOperation = "user-create"
	AdminUserDisable     AdminOperation = "user-disable"
	AdminUserEnable      AdminOperation = "user-enable"
)

type AdminRequest struct {
	Operation AdminOperation `json:"op"`
	Username  string         `json:"username,omitempty"`
	Email     string         `json:"email,omitempty"`
	Password  string         `json:"password,omitempty"`
}

type AdminResponse struct {
	OK      bool          `json:"ok"`
	Error   string        `json:"error,omitempty"`
	Stream  io.ReadCloser `json:"-"`
	Cleanup func()        `json:"-"`
}

type AdminHandler func(request AdminRequest) (AdminResponse, error)

type logFunc func(format string, args ...any)

type sealedRotationTarget struct {
	name       string
	collection string
	field      string
	isJSON     bool
	aad        string
	aadForKey  bool
	includeKey func(string) bool
}

type DB = Store

type Store struct {
	core.App

	dataDir string
	lock    *dataLock
	logger  logFunc
	sleep   func(duration time.Duration)

	busyRetries atomic.Int64
	secretBox   atomic.Pointer[SecretBox]

	walInterval  time.Duration
	walThreshold int64
	walStop      chan struct{}
	walWait      sync.WaitGroup

	cronInterval time.Duration

	adminHandlersMutex sync.RWMutex
	adminHandlers      map[AdminOperation]AdminHandler
	adminAllowedUID    atomic.Uint32
	admin              *adminServer

	userRevocationMutex sync.RWMutex
	userRevocationHook  func(string)

	scopeMutationMutex sync.Mutex

	logMutex          sync.Mutex
	logQueue          []pendingLog
	logWake           chan struct{}
	logStop           chan struct{}
	logWait           sync.WaitGroup
	logStarted        bool
	logFlushInterval  time.Duration
	logBatchSize      int
	logRetentionLimit int

	closeOnce sync.Once
	closeErr  error
}

type adminServer struct {
	listener   net.Listener
	path       string
	acceptDone chan struct{}
	waitGroup  sync.WaitGroup
}

type CompanyScopeValidationError struct {
	Message string
}

func (err *CompanyScopeValidationError) Error() string {
	return err.Message
}

type AssetStore struct {
	store   *Store
	company *CompanyStore
	txApp   core.App
}

type ExplorationStore struct {
	store         *Store
	explorationID string
}

type Company struct {
	ID        string  `json:"id"`
	Name      string  `json:"name"`
	NKey      string  `json:"nkey"`
	Logo      *string `json:"logo,omitempty"`
	CreatedAt string  `json:"created_at"`
	UpdatedAt string  `json:"updated_at"`
}

type CompanyWithScope struct {
	Company
	Scope      []ScopeRule `json:"scope"`
	AssetCount int         `json:"asset_count"`
}

type ScopeRule struct {
	ID        string `json:"id"`
	CompanyID string `json:"company_id"`
	Kind      string `json:"kind"`
	Domain    string `json:"domain,omitempty"`
	Net       string `json:"net,omitempty"`
	Value     string `json:"value,omitempty"`
	Raw       string `json:"raw"`
	Reason    string `json:"reason,omitempty"`
}

type ScopeInput struct {
	Kind  string `json:"kind,omitempty"`
	Value string `json:"value"`
}

type ParsedScope struct {
	Kind   string
	Domain string
	Net    string
	Value  string
	Raw    string
}

type AuthItem struct {
	Type        string `json:"type,omitempty"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	Token       string `json:"token,omitempty"`
	Description string `json:"description,omitempty"`
}

type ParamItem struct {
	Location string `json:"location"`
	Name     string `json:"name"`
	Value    string `json:"value,omitempty"`
	Type     string `json:"type,omitempty"`
}

type PortService struct {
	Port    int    `json:"port"`
	Service string `json:"service,omitempty"`
}

type Asset struct {
	ID                string           `json:"id"`
	Type              string           `json:"type"`
	CompanySource     string           `json:"-"`
	CompanyID         *string          `json:"company_id,omitempty"`
	TaskIDs           []string         `json:"task_ids"`
	Domain            string           `json:"domain,omitempty"`
	RootDomain        string           `json:"root_domain,omitempty"`
	IP                string           `json:"ip,omitempty"`
	CSegment          string           `json:"c_segment,omitempty"`
	Port              *int             `json:"port,omitempty"`
	ICP               string           `json:"icp,omitempty"`
	BoundDomains      []string         `json:"bound_domains,omitempty"`
	OpenPorts         []map[string]any `json:"open_ports,omitempty"`
	RecordType        string           `json:"record_type,omitempty"`
	RecordValue       []string         `json:"record_value,omitempty"`
	BundleID          string           `json:"bundle_id,omitempty"`
	AppName           string           `json:"app_name,omitempty"`
	Category          string           `json:"category,omitempty"`
	AppDescription    string           `json:"app_description,omitempty"`
	AppICP            string           `json:"app_icp,omitempty"`
	URL               string           `json:"url,omitempty"`
	ServiceType       string           `json:"service_type,omitempty"`
	ServiceName       string           `json:"service_name,omitempty"`
	FaviconMMH3       string           `json:"favicon_mmh3,omitempty"`
	StatusCode        *int             `json:"status_code,omitempty"`
	ContentLength     *int64           `json:"content_length,omitempty"`
	PageTitle         string           `json:"page_title,omitempty"`
	Technologies      []string         `json:"technologies,omitempty"`
	Auth              []map[string]any `json:"auth,omitempty"`
	Method            string           `json:"method,omitempty"`
	Params            []map[string]any `json:"params,omitempty"`
	Extra             map[string]any   `json:"extra,omitempty"`
	LastSeen          string           `json:"last_seen"`
	TaskSource        string           `json:"task_source,omitempty"`
	TaskSourceSummary string           `json:"task_source_summary,omitempty"`
	TaskSourceNodeID  *string          `json:"task_source_node_id,omitempty"`
}

type UpsertRootDomainReq struct {
	Domain string
	ICP    string
	TaskID string
}

type UpsertIPReq struct {
	IP           string
	BoundDomains []string
	OpenPorts    []PortService
	TaskID       string
}

type UpsertSubdomainReq struct {
	Domain      string
	RecordType  string
	RecordValue []string
	ICP         string
	TaskID      string
}

type UpsertAppReq struct {
	Name        string
	BundleID    string
	Category    string
	Description string
	ICP         string
	CompanyID   *string
	TaskID      string
}

type UpsertHTTPServiceReq struct {
	URL           string
	Technologies  []string
	StatusCode    *int
	ContentLength *int64
	PageTitle     string
	FaviconMMH3   string
	Auth          []map[string]any
	IP            string
	TaskID        string
}

type UpsertOtherServiceReq struct {
	Domain      string
	IP          string
	Port        int
	ServiceName string
	Auth        []map[string]any
	TaskID      string
}

type UpsertEndpointReq struct {
	URL    string
	Method string
	Params []map[string]any
	IP     string
	TaskID string
}

type TaskAssetMutation struct {
	Requested int `json:"requested"`
	Attached  int `json:"attached"`
	Existing  int `json:"existing"`
}

type TaskAssetScopeMutation struct {
	Requested      int `json:"requested"`
	AssetsLinked   int `json:"assets_linked"`
	AssetsExisting int `json:"assets_existing"`
	ScopesAdded    int `json:"scopes_added"`
	ScopesExisting int `json:"scopes_existing"`
}

type IntentAsset struct {
	IntentID      string  `json:"intent_id"`
	AssetID       string  `json:"asset_id"`
	Type          string  `json:"type"`
	Label         string  `json:"label"`
	Source        string  `json:"source"`
	SourceSummary string  `json:"source_summary"`
	SourceNodeID  *string `json:"source_node_id,omitempty"`
	SourceTaskID  string  `json:"source_task_id"`
	Inherited     bool    `json:"inherited"`
}

type TaskScope struct {
	ID                 string  `json:"id"`
	TaskID             string  `json:"task_id"`
	Kind               string  `json:"kind"`
	CompanyID          *string `json:"company_id,omitempty"`
	CompanyName        string  `json:"company_name,omitempty"`
	Domain             string  `json:"domain,omitempty"`
	Net                string  `json:"net,omitempty"`
	Value              string  `json:"value,omitempty"`
	Source             string  `json:"source"`
	Reason             string  `json:"reason,omitempty"`
	ApprovedByOperator bool    `json:"approved_by_operator"`
	Expanded           bool    `json:"expanded"`
}

type CoverageAsset struct {
	ID    string `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
}

type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

type Coverage struct {
	Enabled     bool             `json:"enabled"`
	ScopeRows   int              `json:"scope_rows"`
	Denominator int              `json:"denominator"`
	Tested      int              `json:"tested"`
	Pct         *float64         `json:"pct"`
	ByType      []CoverageByType `json:"by_type"`
}

type AssetInterceptRule struct {
	ID        string    `json:"id"`
	Enabled   bool      `json:"enabled"`
	Kind      string    `json:"kind"`
	Pattern   string    `json:"pattern"`
	Note      string    `json:"note"`
	Builtin   bool      `json:"builtin"`
	Action    string    `json:"action,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type AssetGateDecision struct {
	Allowed bool
	Reason  string
}

type AssetInterceptHit struct {
	Asset  *Asset
	Reason string
}

type FactProvenance struct {
	Source           string
	Origin           string
	ToolResultID     string
	Verified         bool
	VerificationNote string
}

type Node struct {
	FindingID              string          `json:"finding_id,omitempty"`
	FindingNodeID          string          `json:"finding_node_id,omitempty"`
	TrafficCount           int             `json:"traffic_count,omitempty"`
	ID                     string          `json:"id"`
	Seq                    int64           `json:"-"`
	Kind                   string          `json:"kind"`
	Payload                json.RawMessage `json:"payload"`
	Priority               int             `json:"priority"`
	State                  string          `json:"state"`
	Origin                 string          `json:"origin,omitempty"`
	Owner                  string          `json:"owner,omitempty"`
	BlockedReason          string          `json:"blocked_reason,omitempty"`
	DeleteReason           string          `json:"delete_reason,omitempty"`
	Anchors                []string        `json:"anchors,omitempty"`
	CreatedAt              time.Time       `json:"created_at"`
	SourceTaskID           string          `json:"source_task_id,omitempty"`
	Inherited              bool            `json:"inherited,omitempty"`
	Source                 string          `json:"source,omitempty"`
	ProvenanceToolResultID string          `json:"provenance_tool_result_id,omitempty"`
	Verified               bool            `json:"verified"`
	VerificationNote       string          `json:"verification_note,omitempty"`
}

type Activity struct {
	ID               string          `json:"id"`
	Seq              int64           `json:"-"`
	NodeID           *string         `json:"node_id,omitempty"`
	Worker           string          `json:"worker,omitempty"`
	Kind             string          `json:"kind,omitempty"`
	Tool             string          `json:"tool,omitempty"`
	ToolUseID        string          `json:"tool_use_id,omitempty"`
	IsError          bool            `json:"is_error"`
	Summary          string          `json:"summary,omitempty"`
	Detail           string          `json:"-"`
	Metadata         json.RawMessage `json:"metadata,omitempty"`
	CreatedAt        time.Time       `json:"created_at"`
	InputTokens      *int            `json:"input_tokens,omitempty"`
	OutputTokens     *int            `json:"output_tokens,omitempty"`
	CacheReadTokens  *int            `json:"cache_read_tokens,omitempty"`
	CacheWriteTokens *int            `json:"cache_write_tokens,omitempty"`
	SourceTaskID     string          `json:"source_task_id,omitempty"`
	Inherited        bool            `json:"inherited,omitempty"`
	MainSeg          *int            `json:"main_seg,omitempty"`
}

type TokenUsage struct {
	Worker           string `json:"worker"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

type SessionTokenUsage struct {
	Session          string `json:"session"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

type DailyTokenBucket struct {
	Day             string `json:"day"`
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

type Edge struct {
	From string
	Rel  string
	To   string
}

type NodeFilter struct {
	Kinds  []string
	States []string
	Query  string
	Asc    bool
}

type ActivitySessionFilter struct {
	Worker  string
	NodeID  *string
	Main    bool
	MainSeg *int
}

type MainSession struct {
	Seq       int       `json:"seq"`
	CreatedAt time.Time `json:"created_at"`
}

type AssetRef struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	State        string `json:"state"`
	Summary      string `json:"summary"`
	SourceTaskID string `json:"source_task_id,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

type GoalCounts struct{ Total, Met int }

type FindingSeverityCounts struct{ Critical, High, Medium, Low int }

type TaskListMetrics struct {
	Tokens         TokenUsage
	LastActivity   int64
	Goals          GoalCounts
	RunningIntents int
	Findings       FindingSeverityCounts
}

type IntentCleanup struct {
	Intents    int64 `json:"intents"`
	Facts      int64 `json:"facts"`
	Findings   int64 `json:"findings"`
	Activities int64 `json:"activities"`
}

type IntentLease struct {
	IntentID  string
	Owner     string
	ExpiresAt time.Time
}

type Constraint struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Text      string    `json:"text"`
	Origin    string    `json:"origin,omitempty"`
	CreatedAt time.Time `json:"created_at"`
}

type CoverageEntry struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	AssetID   *string   `json:"asset_id,omitempty"`
	Surface   string    `json:"surface"`
	RiskClass string    `json:"risk_class"`
	Status    string    `json:"status"`
	Notes     string    `json:"notes"`
	UpdatedBy string    `json:"updated_by"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type FrontierCell struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	AssetID   string    `json:"asset_id"`
	Surface   string    `json:"surface"`
	RiskArea  string    `json:"risk_area"`
	Actor     string    `json:"actor"`
	Status    string    `json:"status"`
	UpdatedAt time.Time `json:"updated_at"`
}

type CoverageSummary struct {
	TaskID             string          `json:"task_id"`
	TaskMode           string          `json:"task_mode"`
	Entries            []CoverageEntry `json:"entries"`
	Total              int             `json:"total"`
	Examined           int             `json:"examined"`
	RuledOut           int             `json:"ruled_out"`
	Open               int             `json:"open"`
	Vulnerable         int             `json:"vulnerable"`
	Waived             int             `json:"waived"`
	OutOfScope         int             `json:"out_of_scope"`
	Gaps               []CoverageEntry `json:"gaps"`
	UnexaminedClasses  []string        `json:"unexamined_classes"`
	CompletenessPct    float64         `json:"completeness_pct"`
	Frontier           []FrontierCell  `json:"frontier"`
	FrontierTotal      int             `json:"frontier_total"`
	FrontierOpen       int             `json:"frontier_open"`
	FrontierInProgress int             `json:"frontier_in_progress"`
	FrontierVerified   int             `json:"frontier_verified"`
	FrontierVulnerable int             `json:"frontier_vulnerable"`
	FrontierOutOfScope int             `json:"frontier_out_of_scope"`
	FrontierWaived     int             `json:"frontier_waived"`
	CoverageComplete   bool            `json:"coverage_complete"`
}

type CoverageEntryInput struct {
	TaskID    string
	AssetID   *string
	Surface   string
	RiskClass string
	Status    string
	Notes     string
	UpdatedBy string
}

type CoverageFrontierOptions struct {
	RiskClasses []string
	Actors      []string
}

type Lesson struct {
	ID        string    `json:"id"`
	CompanyID string    `json:"company_id,omitempty"`
	TaskID    string    `json:"task_id"`
	FindingID string    `json:"finding_id,omitempty"`
	Cue       string    `json:"cue"`
	Summary   string    `json:"summary"`
	Promoted  bool      `json:"promoted"`
	Untrusted bool      `json:"untrusted"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type LessonEvidence struct {
	ID              string     `json:"id"`
	LessonID        string     `json:"lesson_id"`
	FindingID       string     `json:"finding_id"`
	WithdrawnAt     *time.Time `json:"withdrawn_at,omitempty"`
	WithdrawnReason string     `json:"withdrawn_reason,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
}

type ShadowLessonInput struct {
	TaskID    string
	FindingID string
	CompanyID string
	Cue       string
	Summary   string
}

type DreamerSettings struct {
	TaskID          string
	Enabled         bool
	Revision        int64
	DailyAttemptCap int
	DailyTokenCap   int64
}

type DreamerSettingsUpdate struct {
	Enabled          bool
	DailyAttemptCap  int
	DailyTokenCap    int64
	ExpectedRevision int64
}

type DreamerBatch struct {
	ID             string     `json:"id"`
	TaskID         string     `json:"task_id"`
	Status         string     `json:"status"`
	Attempts       int        `json:"attempts"`
	TokensUsed     int64      `json:"tokens_used"`
	Examined       int        `json:"examined"`
	CandidateCount int        `json:"candidate_count"`
	CreatedAt      time.Time  `json:"created_at"`
	CompletedAt    *time.Time `json:"completed_at,omitempty"`
}

type DreamerBatchInput struct {
	TaskID         string
	Status         string
	Attempts       int
	TokensUsed     int64
	Examined       int
	CandidateCount int
	Details        json.RawMessage
}

type SkillUsage struct {
	Skill         string `json:"skill"`
	AgentKey      string `json:"agent_key"`
	TaskID        string `json:"task_id"`
	ExplorationID string `json:"exploration_id"`
	IntentID      string `json:"intent_id"`
	SessionID     string `json:"session_id"`
	ArgsLen       int    `json:"args_len"`
	Found         bool   `json:"found"`
}

type SkillStat struct {
	Skill    string     `json:"skill"`
	Calls    int        `json:"calls"`
	Tasks    int        `json:"tasks"`
	Agents   []string   `json:"agents"`
	LastUsed *time.Time `json:"last_used"`
}

type SkillCall struct {
	TS        time.Time `json:"ts"`
	AgentKey  string    `json:"agent_key"`
	TaskID    string    `json:"task_id"`
	SessionID string    `json:"session_id"`
	ArgsLen   int       `json:"args_len"`
}

type ToolUsage struct {
	ToolKey       string `json:"tool_key"`
	AgentKey      string `json:"agent_key"`
	TaskID        string `json:"task_id"`
	ExplorationID string `json:"exploration_id"`
	IntentID      string `json:"intent_id"`
	SessionID     string `json:"session_id"`
}

type LLMUsage struct {
	TaskID        string `json:"task_id"`
	ExplorationID string `json:"exploration_id"`
	Worker        string `json:"worker"`
	Model         string `json:"model"`
	ProfileName   string `json:"profile_name"`
	LatencyMs     int    `json:"latency_ms"`
	InputTokens   int    `json:"input_tokens"`
	OutputTokens  int    `json:"output_tokens"`
	CacheRead     int    `json:"cache_read"`
	CacheWrite    int    `json:"cache_write"`
	Status        string `json:"status"`
}

type ModelTokenStat struct {
	Model            string `json:"model"`
	Calls            int    `json:"calls"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

type ProfileUsage struct {
	ProfileName      string `json:"profile_name"`
	Calls            int    `json:"calls"`
	Tasks            int    `json:"tasks"`
	InputTokens      int    `json:"input_tokens"`
	OutputTokens     int    `json:"output_tokens"`
	CacheReadTokens  int    `json:"cache_read_tokens"`
	CacheWriteTokens int    `json:"cache_write_tokens"`
}

type ProfileDayUsage struct {
	ProfileName     string `json:"profile_name"`
	Date            string `json:"date"`
	InputTokens     int    `json:"input_tokens"`
	OutputTokens    int    `json:"output_tokens"`
	CacheReadTokens int    `json:"cache_read_tokens"`
}

type JudgeDayUsage struct {
	Date         string `json:"date"`
	Calls        int    `json:"calls"`
	InputTokens  int    `json:"input_tokens"`
	OutputTokens int    `json:"output_tokens"`
}

type JudgeUsage struct {
	Calls            int             `json:"calls"`
	InputTokens      int             `json:"input_tokens"`
	OutputTokens     int             `json:"output_tokens"`
	CacheReadTokens  int             `json:"cache_read_tokens"`
	CacheWriteTokens int             `json:"cache_write_tokens"`
	Daily            []JudgeDayUsage `json:"daily"`
}

type LLMRecord struct {
	ID           string    `json:"id"`
	Ts           time.Time `json:"ts"`
	Model        string    `json:"model"`
	ProfileName  string    `json:"profile_name"`
	SessionID    string    `json:"session_id"`
	TaskID       string    `json:"task_id"`
	Worker       string    `json:"worker"`
	LatencyMs    int       `json:"latency_ms"`
	InputTokens  int       `json:"input_tokens"`
	OutputTokens int       `json:"output_tokens"`
	CacheRead    int       `json:"cache_read"`
	CacheWrite   int       `json:"cache_write"`
	Status       string    `json:"status"`
	Error        string    `json:"error,omitempty"`
	RequestBody  string    `json:"request_body,omitempty"`
	ResponseBody string    `json:"response_body,omitempty"`
	RawRequest   string    `json:"raw_request,omitempty"`
	RawResponse  string    `json:"raw_response,omitempty"`
}

type LLMTask struct {
	TaskID string `json:"task_id"`
	Count  int    `json:"count"`
}

type DBLog struct {
	ID        string
	Seq       int64
	CreatedAt time.Time
	Level     string
	Tag       string
	Text      string
}

type TaskBudgetSettings struct {
	TokenBudget         int64
	TurnBudget          int
	IntentTokenBudget   int64
	IntentTurnBudget    int
	WrapupReserveTokens int64
	WrapupReserveTurns  int
	QuietMode           bool
}

type TaskSource struct {
	TaskID        string
	ExplorationID string
	Description   string
	Goal          string
	Status        string
}

type DirectSourceStore struct {
	Task  TaskSource
	Store *ExplorationStore
}

type taskArchiveAggregate struct {
	TokenProfiles     []ProfileUsage    `json:"token_profiles"`
	TokenDaily        []ProfileDayUsage `json:"token_daily"`
	Skills            map[string]int    `json:"skills"`
	SkillStats        []SkillStat       `json:"skill_stats"`
	MissingSkillStats []SkillStat       `json:"missing_skill_stats"`
	Tools             map[string]int    `json:"tools"`
	FindingStats      FindingStats      `json:"finding_stats"`
}

type Task struct {
	ID                   string     `json:"id"`
	Name                 string     `json:"name"`
	CategoryID           *string    `json:"category_id,omitempty"`
	CategoryName         string     `json:"category_name,omitempty"`
	Pinned               bool       `json:"pinned"`
	PinnedAt             *time.Time `json:"pinned_at,omitempty"`
	Description          string     `json:"description"`
	Goal                 string     `json:"goal"`
	ExplorationID        string     `json:"exploration_id"`
	Status               string     `json:"status"`
	Paused               bool       `json:"paused"`
	Queued               bool       `json:"queued"`
	QueuedAt             *time.Time `json:"queued_at,omitempty"`
	QueueMode            string     `json:"queue_mode,omitempty"`
	LLMProfileID         *string    `json:"llm_profile_id,omitempty"`
	LLMProfileIDs        []string   `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID   *string    `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision     int64      `json:"-"`
	LLMFailoverState     string     `json:"llm_failover_state,omitempty"`
	LLMFailoverReason    string     `json:"llm_failover_reason,omitempty"`
	LLMRotate            bool       `json:"llm_rotate"`
	SourceTaskIDs        []string   `json:"source_task_ids,omitempty"`
	CompanyIDs           []string   `json:"company_ids,omitempty"`
	ParentRef            string     `json:"parent_ref,omitempty"`
	CreatedAt            time.Time  `json:"created_at"`
	CompletedAt          *time.Time `json:"completed_at,omitempty"`
	TimeoutSeconds       int        `json:"timeout_seconds"`
	FirstRunAt           *time.Time `json:"first_run_at,omitempty"`
	DeadlineAt           *time.Time `json:"deadline_at,omitempty"`
	TokenBudget          int64      `json:"token_budget,omitempty"`
	TurnBudget           int        `json:"turn_budget,omitempty"`
	IntentTokenBudget    int64      `json:"intent_token_budget,omitempty"`
	IntentTurnBudget     int        `json:"intent_turn_budget,omitempty"`
	WrapupReserveTokens  int64      `json:"wrapup_reserve_tokens,omitempty"`
	WrapupReserveTurns   int        `json:"wrapup_reserve_turns,omitempty"`
	QuietMode            bool       `json:"quiet_mode,omitempty"`
	PausedAt             *time.Time `json:"paused_at,omitempty"`
	PausedTotalSeconds   int64      `json:"paused_total_seconds,omitempty"`
	PlanHeartbeatSeconds int        `json:"plan_heartbeat_seconds"`
	CoverageEnabled      bool       `json:"coverage_enabled"`
	Turbo                bool       `json:"turbo"`
}

type BudgetUsage struct {
	Tokens int64
	Turns  int
}

type TaskCreateOptions struct {
	Name                 string
	CategoryID           *string
	SourceTaskIDs        []string
	CompanyIDs           []string
	LLMProfileIDs        []string
	LLMRotate            bool
	TimeoutSeconds       int
	PlanHeartbeatSeconds int
	TokenBudget          int64
	TurnBudget           int
	IntentTokenBudget    int64
	IntentTurnBudget     int
	WrapupReserveTokens  int64
	WrapupReserveTurns   int
	QuietMode            bool
	Turbo                bool
	CoverageEnabled      *bool
	InterceptRules       []TaskInterceptRuleInput
}

type TaskDeleteResult struct {
	AssetsDeleted     int64
	AssetsDetached    int64
	FindingsDeleted   int64
	LLMRecordsDeleted int64
}

type TaskDeletePreparation struct {
	ExplorationID string
	TrafficHosts  []string
}

type TaskPatch struct {
	Name   *string
	Pinned *bool
	Turbo  *bool
}

type TaskCategory struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	NKey      string    `json:"-"`
	TaskCount int       `json:"task_count"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type TaskLLMProfile struct {
	ProfileID   string     `json:"profile_id"`
	Position    int        `json:"position"`
	Status      string     `json:"status"`
	LastError   string     `json:"last_error,omitempty"`
	ExhaustedAt *time.Time `json:"exhausted_at,omitempty"`
}

type TaskLLMTransition struct {
	PreviousProfileID string
	NextProfileID     *string
	ChainExhausted    bool
	Advanced          bool
	Stale             bool
}

type TaskInterceptRuleInput struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Note    string `json:"note"`
}

type TaskTemplate struct {
	ID             string                   `json:"id"`
	Name           string                   `json:"name"`
	NKey           string                   `json:"-"`
	Description    string                   `json:"description"`
	Goal           string                   `json:"goal"`
	CategoryID     *string                  `json:"category_id"`
	InterceptRules []TaskInterceptRuleInput `json:"intercept_rules"`
	CreatedAt      time.Time                `json:"created_at"`
	UpdatedAt      time.Time                `json:"updated_at"`
}

type TaskTemplateInput struct {
	Name           string
	Description    string
	Goal           string
	CategoryID     *string
	InterceptRules []TaskInterceptRuleInput
}

type TaskTemplatePatch struct {
	Name              *string
	Description       *string
	Goal              *string
	CategoryID        *string
	SetCategoryID     bool
	InterceptRules    []TaskInterceptRuleInput
	SetInterceptRules bool
}

type TaskCredential struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	Label     string    `json:"label"`
	Username  string    `json:"username"`
	Password  string    `json:"password"`
	Role      string    `json:"role"`
	Notes     string    `json:"notes"`
	Source    string    `json:"source"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

type TaskCredentialInput struct {
	Label    string `json:"label"`
	Username string `json:"username"`
	Password string `json:"password"`
	Role     string `json:"role"`
	Notes    string `json:"notes"`
	Source   string `json:"source,omitempty"`
}

type CoverageGraphData struct {
	Nodes []CoverageGraphNode `json:"nodes"`
	Edges []CoverageGraphEdge `json:"edges"`
}

type CoverageGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

type CoverageGraphNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"`
	Label       string `json:"label"`
	Tested      bool   `json:"tested"`
	InScope     bool   `json:"in_scope"`
	AssetID     string `json:"asset_id,omitempty"`
	CompanyID   string `json:"company_id,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RootDomain  string `json:"root_domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	Port        int    `json:"port,omitempty"`
	ServiceType string `json:"service_type,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	PageTitle   string `json:"page_title,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
}

type EgressSnapshot struct {
	ID        string    `json:"id"`
	TaskID    string    `json:"task_id"`
	CompanyID string    `json:"company_id"`
	Kind      string    `json:"kind"`
	Value     string    `json:"value"`
	CreatedAt time.Time `json:"created_at"`
}

type ScopeApprovalSummary struct {
	Pending      []TaskScope `json:"pending"`
	PendingCount int         `json:"pending_count"`
}

type DBFinding struct {
	TrafficCount          int
	EvidenceVersion       int64
	ReportEvidenceVersion int64
	TrafficBindings       []FindingTrafficBinding
	ID                    string
	TaskID                *string
	NodeID                *string
	VulnClass             string
	Name                  string
	Severity              string
	Summary               string
	Evidence              string
	Worker                string
	AssetIDs              []string
	Status                string
	Report                string
	POELevel              int
	VerificationStatus    string
	VerificationNote      string
	Counterevidence       string
	ConfidenceRationale   string
	ReportState           string
	CreatedAt             time.Time
	TaskDescription       string
}

type FindingFilter struct {
	Severity           string
	Status             string
	VulnClass          string
	TaskID             string
	Query              string
	Sort               string
	AssetScope         string
	VerificationStatus string
	ReportState        string
	assetIDs           []string
	assetNone          bool
	assetMiss          bool
}

type FindingGroup struct {
	TaskID          *string   `json:"task_id"`
	TaskName        string    `json:"task_name"`
	TaskDescription string    `json:"task_description"`
	TaskStatus      string    `json:"task_status"`
	Count           int       `json:"count"`
	Critical        int       `json:"critical"`
	High            int       `json:"high"`
	Medium          int       `json:"medium"`
	Low             int       `json:"low"`
	LastFoundAt     time.Time `json:"last_found_at"`
}

type FindingMeta struct {
	TrafficCount        int
	ID                  string
	Status              string
	AssetIDs            []string
	POELevel            int
	VerificationStatus  string
	VerificationNote    string
	Counterevidence     string
	ConfidenceRationale string
	ReportState         string
}

type FindingStats struct {
	Total       int                 `json:"total"`
	Pending     int                 `json:"pending"`
	Critical    int                 `json:"critical"`
	High        int                 `json:"high"`
	Medium      int                 `json:"medium"`
	Low         int                 `json:"low"`
	VulnClasses []string            `json:"vulnclasses"`
	Tasks       []FindingTaskOption `json:"tasks"`
}

type FindingTaskOption struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Count       int    `json:"count"`
}

type FindingVerificationUpdate struct {
	POELevel            *int
	VerificationStatus  *string
	VerificationNote    *string
	Counterevidence     *string
	ConfidenceRationale *string
	ReportState         *string
}

type FindingAssetNode struct {
	Key         string    `json:"key"`
	Parent      string    `json:"parent,omitempty"`
	Kind        string    `json:"kind"`
	Label       string    `json:"label"`
	AssetID     string    `json:"asset_id,omitempty"`
	CompanyID   string    `json:"company_id,omitempty"`
	Self        int       `json:"self"`
	Total       int       `json:"total"`
	Critical    int       `json:"critical"`
	High        int       `json:"high"`
	Medium      int       `json:"medium"`
	Low         int       `json:"low"`
	LastFoundAt time.Time `json:"last_found_at"`
}

type FindingAssetTree struct {
	Nodes        []FindingAssetNode `json:"nodes"`
	FindingTotal int                `json:"finding_total"`
	Truncated    bool               `json:"truncated"`
	DroppedKinds []string           `json:"dropped_kinds,omitempty"`
}

type FindingRetest struct {
	ID             string          `json:"id"`
	FindingID      string          `json:"finding_id"`
	ConversationID *string         `json:"conversation_id"`
	Status         string          `json:"status"`
	Verdict        string          `json:"verdict"`
	Notes          string          `json:"notes"`
	Snapshot       json.RawMessage `json:"snapshot,omitempty"`
	Summary        string          `json:"summary"`
	Evidence       string          `json:"evidence"`
	Error          string          `json:"error"`
	CreatedAt      time.Time       `json:"created_at"`
	StartedAt      *time.Time      `json:"started_at"`
	FinishedAt     *time.Time      `json:"finished_at"`
}

type ActiveFindingRetest struct {
	ID             string `json:"id"`
	FindingID      string `json:"finding_id"`
	ConversationID string `json:"conversation_id"`
	Status         string `json:"status"`
}

type FindingTraffic struct {
	FindingID     string                  `json:"finding_id"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
}

type FindingTrafficBinding struct {
	ID         string                  `json:"id"`
	FindingID  string                  `json:"finding_id"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

type TrafficEvidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	CreatedAt       time.Time `json:"created_at"`
}

type PreparedTrafficEvidence struct {
	Ref      TrafficRef
	Snapshot TrafficEvidenceSnapshot
}

type RecordFindingInput struct {
	TaskID        string
	ExplorationID string
	IntentID      string
	VulnClass     string
	Name          string
	Severity      string
	Summary       string
	Evidence      string
	Worker        string
	AssetIDs      []string
}

type RecordedFinding struct {
	FindingID string          `json:"finding_id"`
	NodeID    string          `json:"finding_node_id"`
	Traffic   *FindingTraffic `json:"traffic"`
}

type InterceptRule struct {
	ID             string    `json:"id"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	Priority       int       `json:"priority"`
	MatchTarget    string    `json:"match_target"`
	MatchType      string    `json:"match_type"`
	Pattern        string    `json:"pattern"`
	Action         string    `json:"action"`
	Message        string    `json:"message"`
	TimeoutEnabled bool      `json:"timeout_enabled"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	TimeoutAction  string    `json:"timeout_action"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type InterceptPending struct {
	ID             string          `json:"id"`
	RuleID         *string         `json:"rule_id"`
	ConversationID *string         `json:"conversation_id"`
	TaskID         *string         `json:"task_id"`
	AgentName      string          `json:"agent_name"`
	ToolName       string          `json:"tool_name"`
	ToolInput      json.RawMessage `json:"tool_input"`
	Status         string          `json:"status"`
	DecisionSource string          `json:"decision_source"`
	DecidedBy      string          `json:"decided_by"`
	RiskLevel      string          `json:"risk_level"`
	Reason         string          `json:"reason"`
	DecidedAt      *time.Time      `json:"decided_at"`
	CreatedAt      time.Time       `json:"created_at"`
}

type InterceptApprovalFilter struct {
	Status         string
	DecisionSource string
	DecidedBy      string
}

type InterceptApprovalRow struct {
	InterceptPending
	ConvTitle    string `json:"conv_title"`
	ConvAgentKey string `json:"conv_agent_key"`
	RuleName     string `json:"rule_name"`
}

type InterceptContextEntry struct {
	Kind      string `json:"kind"`
	Tool      string `json:"tool,omitempty"`
	ToolUseID string `json:"tool_use_id,omitempty"`
	Text      string `json:"text"`
	IsError   bool   `json:"is_error,omitempty"`
	Truncated bool   `json:"truncated,omitempty"`
}

type InterceptAudit struct {
	RunID            string                  `json:"run_id,omitempty"`
	ToolUseID        string                  `json:"tool_use_id,omitempty"`
	Correlation      string                  `json:"correlation"`
	InputDigest      string                  `json:"input_digest"`
	UserMessage      string                  `json:"user_message"`
	UserTruncated    bool                    `json:"user_truncated,omitempty"`
	Context          []InterceptContextEntry `json:"context"`
	ContextTruncated bool                    `json:"context_truncated,omitempty"`
	CapturedAt       time.Time               `json:"captured_at"`
	ModelFallback    bool                    `json:"model_fallback,omitempty"`
	ModelInput       json.RawMessage         `json:"model_input,omitempty"`
	ModelInputDigest string                  `json:"model_input_digest,omitempty"`
	InitialAction    string                  `json:"initial_action"`
	InitialReason    string                  `json:"initial_reason"`
	EffectiveAction  string                  `json:"effective_action,omitempty"`
	DecisionReason   string                  `json:"decision_reason,omitempty"`
	RuleName         string                  `json:"rule_name,omitempty"`
	ConfigDigest     string                  `json:"config_digest,omitempty"`
	ProfileID        string                  `json:"profile_id,omitempty"`
	ExecutionStatus  string                  `json:"execution_status"`
	Output           string                  `json:"output,omitempty"`
	OutputTruncated  bool                    `json:"output_truncated,omitempty"`
	ExecutionEndedAt *time.Time              `json:"execution_ended_at,omitempty"`
}

type InterceptDetail struct {
	InterceptApprovalRow
	Audit *InterceptAudit `json:"audit"`
}

type InterceptExecution struct {
	ConversationID *string    `json:"conversation_id,omitempty"`
	TaskID         *string    `json:"task_id,omitempty"`
	Session        string     `json:"session"`
	Seq            string     `json:"seq"`
	Items          []Activity `json:"-"`
}

type NotificationChannel struct {
	ID         string          `json:"id"`
	Name       string          `json:"name"`
	Kind       string          `json:"kind"`
	Mode       string          `json:"mode"`
	Config     json.RawMessage `json:"config"`
	Filter     json.RawMessage `json:"filter"`
	Enabled    *bool           `json:"enabled,omitempty"`
	RatePerMin int             `json:"rate_per_min"`
	CreatedAt  time.Time       `json:"created_at"`
	UpdatedAt  time.Time       `json:"updated_at"`
}

type NotificationEvent struct {
	ID        string          `json:"id"`
	Kind      string          `json:"kind"`
	FindingID string          `json:"finding_id"`
	Snapshot  json.RawMessage `json:"snapshot"`
	CreatedAt time.Time       `json:"created_at"`
}

type NotificationStats struct {
	Channels     int   `json:"channels"`
	ChannelsOn   int   `json:"channels_on"`
	Pending      int   `json:"pending"`
	Failed       int   `json:"failed"`
	SentToday    int   `json:"sent_today"`
	BacklogAgeMS int64 `json:"backlog_age_ms"`
}

type NotificationDelivery struct {
	ID            string               `json:"id"`
	EventID       string               `json:"event_id"`
	ChannelID     string               `json:"channel_id"`
	State         string               `json:"state"`
	Attempts      int                  `json:"attempts"`
	NextAttemptAt time.Time            `json:"next_attempt_at"`
	LastError     string               `json:"last_error"`
	BatchID       *int64               `json:"batch_id,omitempty"`
	CreatedAt     time.Time            `json:"created_at"`
	SentAt        *time.Time           `json:"sent_at,omitempty"`
	Snapshot      json.RawMessage      `json:"snapshot,omitempty"`
	Channel       *NotificationChannel `json:"-"`
	FindingID     string               `json:"finding_id"`
	EventKind     string               `json:"event_kind"`
	ChannelName   string               `json:"channel_name"`
	ChannelKind   string               `json:"channel_kind"`
}

type NotificationDeliveryFilter struct {
	ChannelID string
	State     string
	EventKind string
}

type ProxyPoolEntry struct {
	ID          string     `json:"id"`
	Label       string     `json:"label"`
	Address     string     `json:"-"`
	Enabled     bool       `json:"enabled"`
	Active      bool       `json:"active"`
	EgressIP    string     `json:"egress_ip,omitempty"`
	LastCheckAt *time.Time `json:"last_check_at,omitempty"`
	LastCheckOK *bool      `json:"last_check_ok,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
}

type TargetPin struct {
	ID                string     `json:"id"`
	ScopeType         string     `json:"scope_type"`
	ScopeID           string     `json:"scope_id"`
	TargetKey         string     `json:"target_key"`
	Host              string     `json:"host"`
	Port              int        `json:"port"`
	PinnedIPs         []string   `json:"pinned_ips"`
	NameOnlyEffective bool       `json:"name_only_effective"`
	CreatedBy         string     `json:"created_by"`
	RevokedAt         *time.Time `json:"revoked_at,omitempty"`
	CreatedAt         time.Time  `json:"created_at"`
}

type TargetScopeGrant struct {
	ScopeType string
	ScopeID   string
	Kind      string
	Value     string
}

type TaskTargetGateState struct {
	Configured *bool `json:"target_gate"`
	OptOut     bool  `json:"target_gate_opt_out"`
	Effective  bool  `json:"effective"`
}

type ChatBridge struct {
	ID             string    `json:"id"`
	Kind           string    `json:"kind"`
	Name           string    `json:"name"`
	Enabled        bool      `json:"enabled"`
	BotToken       string    `json:"-"`
	AllowedChatIDs []string  `json:"allowed_chat_ids"`
	AllowedUserIDs []string  `json:"allowed_user_ids"`
	ShareText      bool      `json:"share_text"`
	ConfigVersion  int64     `json:"config_version"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type ChatBridgeApproval struct {
	ID            string     `json:"id"`
	BridgeID      string     `json:"bridge_id"`
	ApprovalID    string     `json:"approval_id"`
	NonceSHA256   string     `json:"nonce_sha256"`
	ConfigVersion int64      `json:"config_version"`
	ExpiresAt     time.Time  `json:"expires_at"`
	ConsumedAt    *time.Time `json:"consumed_at,omitempty"`
}

type ChatMention struct {
	Kind        string `json:"kind"`
	ID          string `json:"id"`
	Label       string `json:"label"`
	Description string `json:"description"`
}

type ChatMentionPage struct {
	Items      []ChatMention `json:"items"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

type CommandRecord struct {
	ID        string    `json:"id"`
	ExpID     string    `json:"exploration_id"`
	Worker    string    `json:"worker"`
	Tool      string    `json:"tool"`
	Command   string    `json:"command"`
	Output    string    `json:"output"`
	IsError   bool      `json:"is_error"`
	CreatedAt time.Time `json:"created_at"`
}

type ToolStat struct {
	Tool   string `json:"tool"`
	Total  int    `json:"total"`
	Errors int    `json:"errors"`
}

type Agent struct {
	ID                        string  `json:"id"`
	Key                       string  `json:"key"`
	Name                      string  `json:"name"`
	Description               string  `json:"description"`
	Role                      string  `json:"role"`
	Builtin                   bool    `json:"builtin"`
	Enabled                   bool    `json:"enabled"`
	LLMProfileID              *string `json:"llm_profile_id"`
	MaxTurns                  int     `json:"max_turns"`
	RunSecs                   int     `json:"run_seconds"`
	WebSearch                 bool    `json:"web_search"`
	InteractiveShell          bool    `json:"interactive_shell"`
	WrapupPrompt              string  `json:"wrapup_prompt"`
	WrapupMaxTurns            int     `json:"wrapup_max_turns"`
	TaskTimeoutWrapupPrompt   string  `json:"task_timeout_wrapup_prompt"`
	TaskTimeoutWrapupMaxTurns int     `json:"task_timeout_wrapup_max_turns"`
	TriggerRunMode            string  `json:"trigger_run_mode"`
	TriggerMergeMode          string  `json:"trigger_merge_mode"`
	TriggerMaxParallel        int     `json:"trigger_max_parallel"`
}

type LLMProfile struct {
	ID                   string            `json:"id"`
	Name                 string            `json:"name"`
	Format               string            `json:"format"`
	BaseURL              string            `json:"base_url,omitempty"`
	Proxy                string            `json:"proxy,omitempty"`
	Model                string            `json:"model"`
	APIKey               string            `json:"-"`
	APIKeyHint           string            `json:"api_key_hint,omitempty"`
	RatePerSecond        float64           `json:"rate_per_second"`
	RatePerMinute        float64           `json:"rate_per_minute"`
	ContextWindowK       int               `json:"context_window_k"`
	ThinkingType         string            `json:"thinking_type"`
	ReasoningEffort      string            `json:"reasoning_effort"`
	IsDefault            bool              `json:"is_default"`
	Priority             int               `json:"priority"`
	PoolExclude          bool              `json:"pool_exclude"`
	Streaming            bool              `json:"streaming"`
	MaxTokens            int               `json:"max_tokens"`
	MaxTokensField       string            `json:"max_tokens_field"`
	SessionHeaderKey     string            `json:"session_header_key"`
	CustomHeaders        map[string]string `json:"custom_headers,omitempty"`
	UserAgent            string            `json:"user_agent,omitempty"`
	Retry                RetryOverride     `json:"retry"`
	InputPricePer1M      *float64          `json:"input_price_per_1m"`
	OutputPricePer1M     *float64          `json:"output_price_per_1m"`
	CacheReadPricePer1M  *float64          `json:"cache_read_price_per_1m"`
	CacheWritePricePer1M *float64          `json:"cache_write_price_per_1m"`
}

type MCPServer struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Transport string          `json:"transport"`
	Command   string          `json:"command,omitempty"`
	Args      json.RawMessage `json:"args"`
	Env       json.RawMessage `json:"env"`
	URL       string          `json:"url,omitempty"`
	Enabled   bool            `json:"enabled"`
	Insecure  bool            `json:"insecure"`
	Tools     []string        `json:"tools,omitempty"`
}

type MCPTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
}

type PromptVar struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Example     string `json:"example"`
	Source      string `json:"source"`
}

type PromptVersion struct {
	Version   int       `json:"version"`
	Template  string    `json:"template_text"`
	Note      string    `json:"note,omitempty"`
	CreatedAt time.Time `json:"ts"`
}

type RetryOverride struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
}

type RetryRule struct {
	Attempts   int `json:"attempts"`
	IntervalMS int `json:"interval_ms"`
}

type LLMRetryPolicy struct {
	Connect RetryRule `json:"connect"`
	Empty   RetryRule `json:"empty"`
	Stream  RetryRule `json:"stream"`
	Breaker RetryRule `json:"breaker"`
	Intent  RetryRule `json:"intent"`
}

type LLMHealth struct {
	ProfileID string     `json:"profile_id"`
	Fails     int        `json:"fails"`
	Trips     int        `json:"trips"`
	OpenUntil *time.Time `json:"open_until"`
	LastError string     `json:"last_error"`
	LastAt    time.Time  `json:"last_at"`
}

type Conversation struct {
	ID           string     `json:"id"`
	AgentKey     string     `json:"agent_key"`
	Title        string     `json:"title"`
	LLMProfileID *string    `json:"llm_profile_id,omitempty"`
	Pinned       bool       `json:"pinned"`
	PinnedAt     *time.Time `json:"pinned_at,omitempty"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"updated_at"`
}

type ConversationPatch struct {
	Title  *string
	Pinned *bool
}

type ConvTokenSummary struct {
	LLMProfileID     *string `json:"llm_profile_id"`
	CreatedAt        string  `json:"created_at"`
	InputTokens      int     `json:"input_tokens"`
	OutputTokens     int     `json:"output_tokens"`
	CacheReadTokens  int     `json:"cache_read_tokens"`
	CacheWriteTokens int     `json:"cache_write_tokens"`
}

type Tool struct {
	Key         string          `json:"key"`
	System      bool            `json:"system"`
	Description string          `json:"description"`
	Schema      json.RawMessage `json:"schema"`
	Agents      []string        `json:"agents"`
	Enabled     bool            `json:"enabled"`
	Kind        string          `json:"kind"`
	Exec        json.RawMessage `json:"exec"`
	Deferred    bool            `json:"deferred"`
	Calls       int             `json:"calls"`
}

type TrafficHook struct {
	ID          string
	Name        string
	Description string
	Phase       string
	Enabled     bool
	Source      string
	Version     int
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type TrafficHookVersion struct {
	ID        string
	HookID    string
	Version   int
	Source    string
	Note      string
	CreatedAt time.Time
}

type TrafficRewriteRule struct {
	ID        string
	Name      string
	Enabled   bool
	Priority  int
	Phase     string
	Matchers  []byte
	Actions   []byte
	CreatedAt time.Time
	UpdatedAt time.Time
}

type AgentTrigger struct {
	ID                 string     `json:"id"`
	AgentKey           string     `json:"agent_key"`
	Enabled            bool       `json:"enabled"`
	IntervalSec        int        `json:"interval_sec"`
	OnFinding          bool       `json:"on_finding"`
	OnGoalMet          bool       `json:"on_goal_met"`
	OnTaskTimeout      bool       `json:"on_task_timeout"`
	OnToolCall         bool       `json:"on_tool_call"`
	OnTaskCreate       bool       `json:"on_task_create"`
	IntervalMessage    string     `json:"interval_message"`
	FindingMessage     string     `json:"finding_message"`
	GoalMessage        string     `json:"goal_message"`
	TaskTimeoutMessage string     `json:"task_timeout_message"`
	ToolCallMessage    string     `json:"tool_call_message"`
	TaskCreateMessage  string     `json:"task_create_message"`
	ToolNames          []string   `json:"tool_names"`
	LastFire           *time.Time `json:"last_fire,omitempty"`
}

type TaskEvent struct {
	Seq        int64  `json:"-"`
	NodeID     string `json:"node_id"`
	TaskID     string `json:"task_id"`
	TaskDesc   string `json:"task_description"`
	TaskGoal   string `json:"task_goal"`
	Summary    string `json:"summary"`
	VulnClass  string `json:"vulnclass"`
	Severity   string `json:"severity"`
	Tool       string `json:"tool"`
	ToolInput  string `json:"tool_input"`
	ToolOutput string `json:"tool_output"`
	ToolIsErr  bool   `json:"tool_is_err"`
}
