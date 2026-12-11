package api

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

type stubAssetService struct {
	listAssetsFn           func(ctx context.Context, query AssetListQuery) (AssetListResult, error)
	assetCountsFn          func(ctx context.Context, taskID int64) (map[string]int, error)
	insertAssetsFn         func(ctx context.Context, request InsertAssetsRequest) (InsertAssetsResult, error)
	deleteAssetsFn         func(ctx context.Context, ids []int64) (int64, error)
	listCompaniesFn        func(ctx context.Context) ([]*CompanyWithScope, error)
	createCompanyFn        func(ctx context.Context, request CreateCompanyRequest) (CreateCompanyResult, error)
	getCompanyFn           func(ctx context.Context, companyID int64) (CompanyDetail, error)
	deleteCompanyFn        func(ctx context.Context, companyID int64, deleteAssets bool) (DeleteCompanyResult, error)
	updateCompanyScopeFn   func(ctx context.Context, companyID int64, request UpdateCompanyScopeRequest) (UpdateCompanyScopeResult, error)
	reattributeCompaniesFn func(ctx context.Context) error
	ssStatusFn             func(ctx context.Context) (ScopeSentryStatus, error)
	ssDatasourceFn         func(ctx context.Context, request ScopeSentryDatasourceRequest) (ScopeSentryDatasourceResult, error)
	ssProjectsFn           func(ctx context.Context, query ScopeSentryListQuery) (ScopeSentryProjectsResult, error)
	ssTasksFn              func(ctx context.Context, query ScopeSentryListQuery) (ScopeSentryTasksResult, error)
	ssSyncFn               func(ctx context.Context, request ScopeSentrySyncRequest) (ScopeSentrySyncResult, error)
}

func (stub *stubAssetService) ListAssets(ctx context.Context, query AssetListQuery) (AssetListResult, error) {
	return stub.listAssetsFn(ctx, query)
}

func (stub *stubAssetService) AssetCounts(ctx context.Context, taskID int64) (map[string]int, error) {
	return stub.assetCountsFn(ctx, taskID)
}

func (stub *stubAssetService) InsertAssets(ctx context.Context, request InsertAssetsRequest) (InsertAssetsResult, error) {
	return stub.insertAssetsFn(ctx, request)
}

func (stub *stubAssetService) DeleteAssets(ctx context.Context, ids []int64) (int64, error) {
	return stub.deleteAssetsFn(ctx, ids)
}

func (stub *stubAssetService) ListCompanies(ctx context.Context) ([]*CompanyWithScope, error) {
	return stub.listCompaniesFn(ctx)
}

func (stub *stubAssetService) CreateCompany(ctx context.Context, request CreateCompanyRequest) (CreateCompanyResult, error) {
	return stub.createCompanyFn(ctx, request)
}

func (stub *stubAssetService) GetCompany(ctx context.Context, companyID int64) (CompanyDetail, error) {
	return stub.getCompanyFn(ctx, companyID)
}

func (stub *stubAssetService) DeleteCompany(ctx context.Context, companyID int64, deleteAssets bool) (DeleteCompanyResult, error) {
	return stub.deleteCompanyFn(ctx, companyID, deleteAssets)
}

func (stub *stubAssetService) UpdateCompanyScope(ctx context.Context, companyID int64, request UpdateCompanyScopeRequest) (UpdateCompanyScopeResult, error) {
	return stub.updateCompanyScopeFn(ctx, companyID, request)
}

func (stub *stubAssetService) ReattributeCompanies(ctx context.Context) error {
	return stub.reattributeCompaniesFn(ctx)
}

func (stub *stubAssetService) ScopeSentryStatus(ctx context.Context) (ScopeSentryStatus, error) {
	return stub.ssStatusFn(ctx)
}

func (stub *stubAssetService) ScopeSentryDatasource(ctx context.Context, request ScopeSentryDatasourceRequest) (ScopeSentryDatasourceResult, error) {
	return stub.ssDatasourceFn(ctx, request)
}

func (stub *stubAssetService) ScopeSentryProjects(ctx context.Context, query ScopeSentryListQuery) (ScopeSentryProjectsResult, error) {
	return stub.ssProjectsFn(ctx, query)
}

func (stub *stubAssetService) ScopeSentryTasks(ctx context.Context, query ScopeSentryListQuery) (ScopeSentryTasksResult, error) {
	return stub.ssTasksFn(ctx, query)
}

func (stub *stubAssetService) ScopeSentrySync(ctx context.Context, request ScopeSentrySyncRequest) (ScopeSentrySyncResult, error) {
	return stub.ssSyncFn(ctx, request)
}

type assetAuthStub struct{}

func (assetAuthStub) VerifyToken(token string) bool {
	return token == "test-token"
}

func newAssetTestEngine(handler *AssetHandler) *gin.Engine {
	engine := NewRouter(RouterConfig{AuthVerifier: assetAuthStub{}})
	handler.RegisterRoutes(engine)
	return engine
}

func TestAssetEndpointsAndQueryBinding(t *testing.T) {
	var gotQuery AssetListQuery
	var gotCountTaskID int64
	var gotInsertReq InsertAssetsRequest
	var gotDeleteIDs []int64

	handler := NewAssetHandler(&stubAssetService{
		listAssetsFn: func(_ context.Context, query AssetListQuery) (AssetListResult, error) {
			gotQuery = query
			if query.DSL == "(" {
				return AssetListResult{}, &ServiceError{Kind: ErrValidation, Message: "invalid dsl"}
			}
			return AssetListResult{
				Count:  1,
				Total:  10,
				Assets: []*Asset{{ID: 1, Type: "root_domain", Domain: "example.com", TaskIDs: []int64{3}}},
			}, nil
		},
		assetCountsFn: func(_ context.Context, taskID int64) (map[string]int, error) {
			gotCountTaskID = taskID
			return map[string]int{"root_domain": 4}, nil
		},
		insertAssetsFn: func(_ context.Context, request InsertAssetsRequest) (InsertAssetsResult, error) {
			gotInsertReq = request
			return InsertAssetsResult{
				Results: []InsertAssetResult{{Index: 0, ID: 9, Type: "root_domain"}},
			}, nil
		},
		deleteAssetsFn: func(_ context.Context, ids []int64) (int64, error) {
			gotDeleteIDs = ids
			return int64(len(ids)), nil
		},
	})
	engine := newAssetTestEngine(handler)

	cases := []struct {
		name        string
		method      string
		target      string
		body        string
		wantStatus  int
		wantContain string
	}{
		{
			name:        "list assets binds filters",
			method:      http.MethodGet,
			target:      "/api/assets?type=subdomain&company_id=5&task_id=9&limit=25&offset=10",
			wantStatus:  http.StatusOK,
			wantContain: `"total":10`,
		},
		{
			name:        "list assets invalid dsl maps to 400",
			method:      http.MethodGet,
			target:      "/api/assets?dsl=(",
			wantStatus:  http.StatusBadRequest,
			wantContain: `"invalid dsl"`,
		},
		{
			name:        "asset counts binds task id",
			method:      http.MethodGet,
			target:      "/api/assets/counts?task_id=12",
			wantStatus:  http.StatusOK,
			wantContain: `"root_domain":4`,
		},
		{
			name:        "insert assets",
			method:      http.MethodPost,
			target:      "/api/assets",
			body:        `{"task_id":3,"assets":[{"type":"root_domain","domain":"example.com"}]}`,
			wantStatus:  http.StatusOK,
			wantContain: `"id":9`,
		},
		{
			name:        "delete assets requires ids",
			method:      http.MethodDelete,
			target:      "/api/assets",
			body:        `{"ids":[]}`,
			wantStatus:  http.StatusBadRequest,
			wantContain: `"ids required"`,
		},
		{
			name:        "delete assets",
			method:      http.MethodDelete,
			target:      "/api/assets",
			body:        `{"ids":[11,12]}`,
			wantStatus:  http.StatusOK,
			wantContain: `"deleted":2`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var bodyReader io.Reader
			if testCase.body != "" {
				bodyReader = strings.NewReader(testCase.body)
			}
			req := httptest.NewRequest(testCase.method, testCase.target, bodyReader)
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			if rec.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, testCase.wantStatus, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), testCase.wantContain) {
				t.Fatalf("body = %s, want contain %s", rec.Body.String(), testCase.wantContain)
			}
		})
	}

	if gotQuery.DSL != "(" || gotCountTaskID != 12 || gotInsertReq.TaskID != 3 || len(gotInsertReq.Assets) != 1 || len(gotDeleteIDs) != 2 {
		t.Fatalf("unexpected service inputs: query=%+v countTask=%d insert=%+v delete=%v",
			gotQuery, gotCountTaskID, gotInsertReq, gotDeleteIDs)
	}
}

func TestCompanyRoutesOverlapDualScopeAndBodyCap(t *testing.T) {
	if MaxCompanyMutationBodyBytes != 2<<20 {
		t.Fatalf("MaxCompanyMutationBodyBytes = %d, want %d", MaxCompanyMutationBodyBytes, 2<<20)
	}

	var reattributed bool
	var gotScopeReq UpdateCompanyScopeRequest
	var createReqs []CreateCompanyRequest
	var gotDeleteAssets bool

	handler := NewAssetHandler(&stubAssetService{
		listCompaniesFn: func(_ context.Context) ([]*CompanyWithScope, error) {
			return []*CompanyWithScope{{Company: Company{ID: 1, Name: "Acme"}, AssetCount: 2}}, nil
		},
		createCompanyFn: func(_ context.Context, request CreateCompanyRequest) (CreateCompanyResult, error) {
			createReqs = append(createReqs, request)
			if request.Name == "dup" {
				return CreateCompanyResult{}, &ServiceError{Kind: ErrConflict, Message: "that company name already exists"}
			}
			return CreateCompanyResult{ID: 7, Created: true, ScopeAdded: len(request.Scope)}, nil
		},
		getCompanyFn: func(_ context.Context, companyID int64) (CompanyDetail, error) {
			if companyID == 999 {
				return CompanyDetail{}, &ServiceError{Kind: ErrNotFound, Message: "company not found"}
			}
			return CompanyDetail{
				Company: &Company{ID: companyID, Name: "Acme"},
				Scope:   []CompanyScopeRule{{ID: 1, CompanyID: companyID, Kind: "domain", Domain: "example.com", Raw: "example.com"}},
			}, nil
		},
		deleteCompanyFn: func(_ context.Context, companyID int64, deleteAssets bool) (DeleteCompanyResult, error) {
			gotDeleteAssets = deleteAssets
			return DeleteCompanyResult{Deleted: 1, AssetsDeleted: 3}, nil
		},
		updateCompanyScopeFn: func(_ context.Context, companyID int64, request UpdateCompanyScopeRequest) (UpdateCompanyScopeResult, error) {
			gotScopeReq = request
			return UpdateCompanyScopeResult{Added: len(request.Scope)}, nil
		},
		reattributeCompaniesFn: func(_ context.Context) error {
			reattributed = true
			return nil
		},
	})
	handler.maxMutationBodySize = 128
	engine := newAssetTestEngine(handler)

	cases := []struct {
		name        string
		method      string
		target      string
		body        string
		wantStatus  int
		wantContain string
	}{
		{
			name:        "list companies",
			method:      http.MethodGet,
			target:      "/api/companies",
			wantStatus:  http.StatusOK,
			wantContain: `"Acme"`,
		},
		{
			name:        "create company with mixed legacy and structured scope",
			method:      http.MethodPost,
			target:      "/api/companies",
			body:        `{"name":"Acme","scope":["example.com",{"kind":"icp","value":"ICP-1"}]}`,
			wantStatus:  http.StatusCreated,
			wantContain: `"scope_added":2`,
		},
		{
			name:        "create duplicate company returns 409",
			method:      http.MethodPost,
			target:      "/api/companies",
			body:        `{"name":"dup"}`,
			wantStatus:  http.StatusConflict,
			wantContain: `"that company name already exists"`,
		},
		{
			name:       "create company over body cap returns 413",
			method:     http.MethodPost,
			target:     "/api/companies",
			body:       `{"name":"` + strings.Repeat("x", 200) + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:        "get company missing returns 404",
			method:      http.MethodGet,
			target:      "/api/companies/999",
			wantStatus:  http.StatusNotFound,
			wantContain: `"company not found"`,
		},
		{
			name:        "get company invalid id returns 400",
			method:      http.MethodGet,
			target:      "/api/companies/abc",
			wantStatus:  http.StatusBadRequest,
			wantContain: `"invalid id"`,
		},
		{
			name:        "delete company accepts empty body",
			method:      http.MethodDelete,
			target:      "/api/companies/7",
			wantStatus:  http.StatusOK,
			wantContain: `"deleted":1`,
		},
		{
			name:        "delete company rejects trailing json",
			method:      http.MethodDelete,
			target:      "/api/companies/7",
			body:        `{}{}`,
			wantStatus:  http.StatusBadRequest,
			wantContain: `"invalid JSON: multiple values"`,
		},
		{
			name:        "delete company reads delete_assets",
			method:      http.MethodDelete,
			target:      "/api/companies/7",
			body:        `{"delete_assets":true}`,
			wantStatus:  http.StatusOK,
			wantContain: `"assets_deleted":3`,
		},
		{
			name:        "static reattribute wins over param scope route",
			method:      http.MethodPost,
			target:      "/api/companies/reattribute",
			wantStatus:  http.StatusOK,
			wantContain: `"ok":true`,
		},
		{
			name:        "param scope invalid id",
			method:      http.MethodPost,
			target:      "/api/companies/notanid/scope",
			body:        `{}`,
			wantStatus:  http.StatusBadRequest,
			wantContain: `"invalid company id"`,
		},
		{
			name:       "param scope over body cap returns 413",
			method:     http.MethodPost,
			target:     "/api/companies/7/scope",
			body:       `{"reason":"` + strings.Repeat("y", 200) + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
		},
		{
			name:        "param scope accepts mixed scope inputs",
			method:      http.MethodPost,
			target:      "/api/companies/7/scope",
			body:        `{"scope":["10.0.0.1",{"kind":"keyword","value":"Acme"}],"reset":true}`,
			wantStatus:  http.StatusOK,
			wantContain: `"added":2`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var bodyReader io.Reader
			if testCase.body != "" {
				bodyReader = strings.NewReader(testCase.body)
			}
			req := httptest.NewRequest(testCase.method, testCase.target, bodyReader)
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			if rec.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, testCase.wantStatus, rec.Body.String())
			}
			if testCase.wantContain != "" && !strings.Contains(rec.Body.String(), testCase.wantContain) {
				t.Fatalf("body = %s, want contain %s", rec.Body.String(), testCase.wantContain)
			}
		})
	}

	if !reattributed || !gotDeleteAssets {
		t.Fatalf("expected reattribute (%v) and deleteAssets (%v) to be recorded", reattributed, gotDeleteAssets)
	}
	if len(createReqs) < 1 || len(createReqs[0].Scope) != 2 || createReqs[0].Scope[0].Value != "example.com" || createReqs[0].Scope[1].Kind != "icp" {
		t.Fatalf("unexpected create scope: %+v", createReqs)
	}
	if !gotScopeReq.Reset || len(gotScopeReq.Scope) != 2 || gotScopeReq.Scope[0].Value != "10.0.0.1" || gotScopeReq.Scope[1].Kind != "keyword" {
		t.Fatalf("unexpected update scope: %+v", gotScopeReq)
	}
}

func TestCompanyScopeInputsRejectsInvalidItem(t *testing.T) {
	var inputs CompanyScopeInputs
	err := json.Unmarshal([]byte(`[123]`), &inputs)
	if err == nil || !strings.Contains(err.Error(), "scope[0] must be a string or {kind,value}") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestScopeSentryRoutes(t *testing.T) {
	var gotProjectsQuery, gotTasksQuery ScopeSentryListQuery

	handler := NewAssetHandler(&stubAssetService{
		ssStatusFn: func(_ context.Context) (ScopeSentryStatus, error) {
			return ScopeSentryStatus{Exists: true, Configured: true, Enabled: true, Tools: []string{"list_tasks"}}, nil
		},
		ssDatasourceFn: func(_ context.Context, request ScopeSentryDatasourceRequest) (ScopeSentryDatasourceResult, error) {
			return ScopeSentryDatasourceResult{ID: 4, Enabled: request.URL != ""}, nil
		},
		ssProjectsFn: func(_ context.Context, query ScopeSentryListQuery) (ScopeSentryProjectsResult, error) {
			gotProjectsQuery = query
			return ScopeSentryProjectsResult{Projects: json.RawMessage(`[{"id":"p1"}]`), Tag: map[string]int{"all": 1}}, nil
		},
		ssTasksFn: func(_ context.Context, query ScopeSentryListQuery) (ScopeSentryTasksResult, error) {
			gotTasksQuery = query
			if query.Search == "down" {
				return ScopeSentryTasksResult{}, &ServiceError{Kind: ErrUpstream, Message: "upstream down"}
			}
			return ScopeSentryTasksResult{Tasks: json.RawMessage(`[{"name":"t1"}]`)}, nil
		},
		ssSyncFn: func(_ context.Context, request ScopeSentrySyncRequest) (ScopeSentrySyncResult, error) {
			if request.Dimension == "" {
				return ScopeSentrySyncResult{}, &ServiceError{Kind: ErrValidation, Message: "dimension must be project or task"}
			}
			return ScopeSentrySyncResult{Synced: map[string]int{"subdomain": 3}}, nil
		},
	})
	engine := newAssetTestEngine(handler)

	cases := []struct {
		name        string
		method      string
		target      string
		body        string
		wantStatus  int
		wantContain string
	}{
		{
			name:        "status",
			method:      http.MethodGet,
			target:      "/api/sync/scopesentry/status",
			wantStatus:  http.StatusOK,
			wantContain: `"list_tasks"`,
		},
		{
			name:        "datasource empty body",
			method:      http.MethodPost,
			target:      "/api/sync/scopesentry/datasource",
			wantStatus:  http.StatusOK,
			wantContain: `"enabled":false`,
		},
		{
			name:        "datasource with url",
			method:      http.MethodPost,
			target:      "/api/sync/scopesentry/datasource",
			body:        `{"url":"https://ss.example"}`,
			wantStatus:  http.StatusOK,
			wantContain: `"enabled":true`,
		},
		{
			name:        "projects defaults negative page and size",
			method:      http.MethodGet,
			target:      "/api/sync/scopesentry/projects?page=-1&size=0&search=acme",
			wantStatus:  http.StatusOK,
			wantContain: `"p1"`,
		},
		{
			name:        "tasks upstream failure returns 502",
			method:      http.MethodGet,
			target:      "/api/sync/scopesentry/tasks?page=2&size=20&search=down",
			wantStatus:  http.StatusBadGateway,
			wantContain: `"upstream down"`,
		},
		{
			name:        "sync validation failure returns 400",
			method:      http.MethodPost,
			target:      "/api/sync/scopesentry/sync",
			body:        `{"targets":["t1"]}`,
			wantStatus:  http.StatusBadRequest,
			wantContain: `"dimension must be project or task"`,
		},
		{
			name:        "sync success",
			method:      http.MethodPost,
			target:      "/api/sync/scopesentry/sync",
			body:        `{"dimension":"task","targets":["t1"]}`,
			wantStatus:  http.StatusOK,
			wantContain: `"subdomain":3`,
		},
	}

	for _, testCase := range cases {
		t.Run(testCase.name, func(t *testing.T) {
			var bodyReader io.Reader
			if testCase.body != "" {
				bodyReader = strings.NewReader(testCase.body)
			}
			req := httptest.NewRequest(testCase.method, testCase.target, bodyReader)
			req.Header.Set("Authorization", "Bearer test-token")
			rec := httptest.NewRecorder()
			engine.ServeHTTP(rec, req)

			if rec.Code != testCase.wantStatus {
				t.Fatalf("status = %d, want %d; body=%s", rec.Code, testCase.wantStatus, rec.Body.String())
			}
			if !strings.Contains(rec.Body.String(), testCase.wantContain) {
				t.Fatalf("body = %s, want contain %s", rec.Body.String(), testCase.wantContain)
			}
		})
	}

	if gotProjectsQuery.Page != 1 || gotProjectsQuery.Size != 50 || gotProjectsQuery.Search != "acme" {
		t.Fatalf("unexpected projects query: %+v", gotProjectsQuery)
	}
	if gotTasksQuery.Page != 2 || gotTasksQuery.Size != 20 || gotTasksQuery.Search != "down" {
		t.Fatalf("unexpected tasks query: %+v", gotTasksQuery)
	}
}
