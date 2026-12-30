package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

type stubFindingService struct {
	listFindingsFn        func(ctx context.Context, query FindingListQuery) (FindingListResult, error)
	findingStatsFn        func(ctx context.Context) (*FindingStats, error)
	exportFindingsFn      func(ctx context.Context, query FindingExportQuery) (FindingExportResult, error)
	getFindingFn          func(ctx context.Context, findingID int64, contextTaskID string) (FindingDTO, error)
	findingLineageFn      func(ctx context.Context, findingID int64) (FindingLineageResult, error)
	patchFindingFn        func(ctx context.Context, findingID int64, request PatchFindingRequest) (FindingDTO, error)
	deleteFindingFn       func(ctx context.Context, findingID int64) error
	findingGroupsFn       func(ctx context.Context, filter FindingFilter, page, limit int) (FindingGroupsPage, error)
	findingAssetTreeFn    func(ctx context.Context, filter FindingFilter) (*FindingAssetTree, error)
	deepenFindingFn       func(ctx context.Context, findingID int64, description string) (DeepenFindingResult, error)
	listActiveRetestsFn   func(ctx context.Context) ([]ActiveFindingRetest, error)
	listFindingRetestsFn  func(ctx context.Context, findingID int64) ([]FindingRetest, error)
	startFindingRetestFn  func(ctx context.Context, findingID int64, notes string) (StartFindingRetestResult, error)
	getTrafficFn          func(ctx context.Context, findingID int64, contextTaskID string) (*FindingTraffic, error)
	bindTrafficFn         func(ctx context.Context, findingID int64, contextTaskID string, refs []TrafficRef) (*FindingTraffic, error)
	updateTrafficFn       func(ctx context.Context, findingID, bindingID int64, contextTaskID string, version int64, role, note *string, remove bool) (*FindingTraffic, error)
	reorderTrafficFn      func(ctx context.Context, findingID int64, contextTaskID string, version int64, order []int64) (*FindingTraffic, error)
	getTrafficDetailFn    func(ctx context.Context, findingID, bindingID int64, contextTaskID string) (FindingTrafficDetail, error)
	getTrafficPreviewFn   func(ctx context.Context, findingID, bindingID int64, contextTaskID, side string, offset, length int64) (EvidencePreview, error)
	downloadTrafficBodyFn func(ctx context.Context, findingID, bindingID int64, contextTaskID, side string) (FindingTrafficBodyDownload, error)
}

func (stub *stubFindingService) ListFindings(ctx context.Context, query FindingListQuery) (FindingListResult, error) {
	return stub.listFindingsFn(ctx, query)
}

func (stub *stubFindingService) FindingStats(ctx context.Context) (*FindingStats, error) {
	return stub.findingStatsFn(ctx)
}

func (stub *stubFindingService) ExportFindings(ctx context.Context, query FindingExportQuery) (FindingExportResult, error) {
	return stub.exportFindingsFn(ctx, query)
}

func (stub *stubFindingService) GetFinding(ctx context.Context, findingID int64, contextTaskID string) (FindingDTO, error) {
	return stub.getFindingFn(ctx, findingID, contextTaskID)
}

func (stub *stubFindingService) FindingLineage(ctx context.Context, findingID int64) (FindingLineageResult, error) {
	return stub.findingLineageFn(ctx, findingID)
}

func (stub *stubFindingService) PatchFinding(ctx context.Context, findingID int64, request PatchFindingRequest) (FindingDTO, error) {
	return stub.patchFindingFn(ctx, findingID, request)
}

func (stub *stubFindingService) DeleteFinding(ctx context.Context, findingID int64) error {
	return stub.deleteFindingFn(ctx, findingID)
}

func (stub *stubFindingService) FindingGroups(ctx context.Context, filter FindingFilter, page, limit int) (FindingGroupsPage, error) {
	return stub.findingGroupsFn(ctx, filter, page, limit)
}

func (stub *stubFindingService) FindingAssetTree(ctx context.Context, filter FindingFilter) (*FindingAssetTree, error) {
	return stub.findingAssetTreeFn(ctx, filter)
}

func (stub *stubFindingService) DeepenFinding(ctx context.Context, findingID int64, description string) (DeepenFindingResult, error) {
	return stub.deepenFindingFn(ctx, findingID, description)
}

func (stub *stubFindingService) ListActiveRetests(ctx context.Context) ([]ActiveFindingRetest, error) {
	return stub.listActiveRetestsFn(ctx)
}

func (stub *stubFindingService) ListFindingRetests(ctx context.Context, findingID int64) ([]FindingRetest, error) {
	return stub.listFindingRetestsFn(ctx, findingID)
}

func (stub *stubFindingService) StartFindingRetest(ctx context.Context, findingID int64, notes string) (StartFindingRetestResult, error) {
	return stub.startFindingRetestFn(ctx, findingID, notes)
}

func (stub *stubFindingService) GetFindingTraffic(ctx context.Context, findingID int64, contextTaskID string) (*FindingTraffic, error) {
	return stub.getTrafficFn(ctx, findingID, contextTaskID)
}

func (stub *stubFindingService) BindFindingTraffic(ctx context.Context, findingID int64, contextTaskID string, refs []TrafficRef) (*FindingTraffic, error) {
	return stub.bindTrafficFn(ctx, findingID, contextTaskID, refs)
}

func (stub *stubFindingService) UpdateFindingTrafficBinding(
	ctx context.Context,
	findingID, bindingID int64,
	contextTaskID string,
	version int64,
	role, note *string,
	remove bool,
) (*FindingTraffic, error) {
	return stub.updateTrafficFn(ctx, findingID, bindingID, contextTaskID, version, role, note, remove)
}

func (stub *stubFindingService) ReorderFindingTraffic(ctx context.Context, findingID int64, contextTaskID string, version int64, order []int64) (*FindingTraffic, error) {
	return stub.reorderTrafficFn(ctx, findingID, contextTaskID, version, order)
}

func (stub *stubFindingService) GetFindingTrafficDetail(ctx context.Context, findingID, bindingID int64, contextTaskID string) (FindingTrafficDetail, error) {
	return stub.getTrafficDetailFn(ctx, findingID, bindingID, contextTaskID)
}

func (stub *stubFindingService) GetFindingTrafficBodyPreview(
	ctx context.Context,
	findingID, bindingID int64,
	contextTaskID, side string,
	offset, length int64,
) (EvidencePreview, error) {
	return stub.getTrafficPreviewFn(ctx, findingID, bindingID, contextTaskID, side, offset, length)
}

func (stub *stubFindingService) DownloadFindingTrafficBody(ctx context.Context, findingID, bindingID int64, contextTaskID, side string) (FindingTrafficBodyDownload, error) {
	return stub.downloadTrafficBodyFn(ctx, findingID, bindingID, contextTaskID, side)
}

type findingAuthStub struct{}

func (findingAuthStub) VerifyToken(token string) bool {
	return token == "test-token"
}

type bytesReadSeekCloser struct {
	*bytes.Reader
	closed *bool
}

func (reader bytesReadSeekCloser) Close() error {
	if reader.closed != nil {
		*reader.closed = true
	}
	return nil
}

func newFindingTestEngine(handler *FindingHandler) *gin.Engine {
	engine := NewRouter(RouterConfig{AuthVerifier: findingAuthStub{}})
	handler.RegisterRoutes(engine)
	return engine
}

func TestFindingCoreGroupsAndRetestRoutes(t *testing.T) {
	var gotExportQuery FindingExportQuery
	var cleanedExport bool
	var closedZip bool

	handler := NewFindingHandler(&stubFindingService{
		listFindingsFn: func(_ context.Context, query FindingListQuery) (FindingListResult, error) {
			item := FindingDTO{ID: "10", VulnClass: "XSS", Severity: "high", Status: "pending"}
			if !query.Paginated {
				return FindingListResult{Items: []FindingDTO{item}}, nil
			}
			return FindingListResult{Paginated: true, Items: []FindingDTO{item}, Total: 1, Page: query.Page, PageSize: query.Limit}, nil
		},
		findingStatsFn: func(_ context.Context) (*FindingStats, error) {
			return &FindingStats{Total: 3, High: 2, VulnClasses: []string{"XSS"}}, nil
		},
		exportFindingsFn: func(_ context.Context, query FindingExportQuery) (FindingExportResult, error) {
			gotExportQuery = query
			if query.Format == "md-zip" {
				return FindingExportResult{
					ContentType: "application/zip",
					Filename:    "findings-20261202-120000.zip",
					ModTime:     time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC),
					Content:     bytesReadSeekCloser{Reader: bytes.NewReader([]byte("PK-zip-bytes")), closed: &closedZip},
					Cleanup:     func() { cleanedExport = true },
				}, nil
			}
			return FindingExportResult{
				ContentType: "text/markdown; charset=utf-8",
				Filename:    "findings-20261202-120000.md",
				Data:        []byte("# Findings"),
			}, nil
		},
		getFindingFn: func(_ context.Context, findingID int64, contextTaskID string) (FindingDTO, error) {
			if findingID == 999 {
				return FindingDTO{}, &ServiceError{Kind: ErrNotFound, Message: "finding not found"}
			}
			return FindingDTO{ID: "5", FindingID: "5", SourceTaskID: contextTaskID, Inherited: contextTaskID != ""}, nil
		},
		findingLineageFn: func(_ context.Context, findingID int64) (FindingLineageResult, error) {
			return FindingLineageResult{
				Nodes: []FindingLineageNode{{ID: "1", Type: "finding"}},
				Edges: []FindingLineageEdge{{Src: "0", Dst: "1", Rel: "spawn"}},
			}, nil
		},
		patchFindingFn: func(_ context.Context, findingID int64, request PatchFindingRequest) (FindingDTO, error) {
			return FindingDTO{ID: "5", Status: *request.Status}, nil
		},
		deleteFindingFn: func(_ context.Context, findingID int64) error {
			return nil
		},
		findingGroupsFn: func(_ context.Context, filter FindingFilter, page, limit int) (FindingGroupsPage, error) {
			return FindingGroupsPage{Items: []FindingGroup{{TaskName: "scan-1", Count: 2}}, Total: 1, FindingTotal: 2, Page: page, PageSize: limit}, nil
		},
		findingAssetTreeFn: func(_ context.Context, filter FindingFilter) (*FindingAssetTree, error) {
			return &FindingAssetTree{Nodes: []FindingAssetNode{{Key: "c:1", Kind: "company", Label: "Acme", Total: 2}}, FindingTotal: 2}, nil
		},
		deepenFindingFn: func(_ context.Context, findingID int64, description string) (DeepenFindingResult, error) {
			if findingID == 409 {
				return DeepenFindingResult{}, &ServiceError{Kind: ErrConflict, Message: "task is being deleted"}
			}
			return DeepenFindingResult{TaskID: "1", IntentID: "22", State: "open", Queued: true}, nil
		},
		listActiveRetestsFn: func(_ context.Context) ([]ActiveFindingRetest, error) {
			return []ActiveFindingRetest{{ID: 3, FindingID: 5, ConversationID: 8, Status: "running"}}, nil
		},
		listFindingRetestsFn: func(_ context.Context, findingID int64) ([]FindingRetest, error) {
			return []FindingRetest{{ID: 3, FindingID: findingID, Status: "finished", Verdict: "fixed"}}, nil
		},
		startFindingRetestFn: func(_ context.Context, findingID int64, notes string) (StartFindingRetestResult, error) {
			created := notes != "existing"
			return StartFindingRetestResult{
				Retest:  &FindingRetest{ID: 4, FindingID: findingID, Status: "pending"},
				Created: created,
			}, nil
		},
	})
	handler.maxDeepenBodyBytes = 64
	handler.maxRetestBodyBytes = 64
	engine := newFindingTestEngine(handler)

	cases := []struct {
		name            string
		method          string
		target          string
		body            string
		wantStatus      int
		wantContain     string
		wantContentType string
		wantDisposition string
	}{
		{
			name:        "bare list without pagination",
			method:      http.MethodGet,
			target:      "/api/exploration/findings",
			wantStatus:  http.StatusOK,
			wantContain: `[{"traffic_count":0`,
		},
		{
			name:        "paginated list envelope",
			method:      http.MethodGet,
			target:      "/api/exploration/findings?page=2&limit=500",
			wantStatus:  http.StatusOK,
			wantContain: `"page":2,"page_size":200`,
		},
		{
			name:        "static stats wins over param id",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/stats",
			wantStatus:  http.StatusOK,
			wantContain: `"vulnclasses":["XSS"]`,
		},
		{
			name:        "static groups wins over param id",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/groups?page=1&limit=10",
			wantStatus:  http.StatusOK,
			wantContain: `"scan-1"`,
		},
		{
			name:        "static asset-tree wins over param id",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/asset-tree",
			wantStatus:  http.StatusOK,
			wantContain: `"Acme"`,
		},
		{
			name:            "export md-single sets attachment headers",
			method:          http.MethodGet,
			target:          "/api/exploration/findings/export?scope=all&format=md-single",
			wantStatus:      http.StatusOK,
			wantContain:     `# Findings`,
			wantContentType: `text/markdown; charset=utf-8`,
			wantDisposition: `attachment; filename="findings-20261202-120000.md"`,
		},
		{
			name:            "export md-zip streams content and runs cleanup",
			method:          http.MethodGet,
			target:          "/api/exploration/findings/export?scope=filtered&format=md-zip",
			wantStatus:      http.StatusOK,
			wantContain:     `PK-zip-bytes`,
			wantContentType: `application/zip`,
			wantDisposition: `attachment; filename="findings-20261202-120000.zip"`,
		},
		{
			name:        "get finding invalid id",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/notanid",
			wantStatus:  http.StatusBadRequest,
			wantContain: `"bad finding id"`,
		},
		{
			name:        "get finding with context task",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/5?context_task=9",
			wantStatus:  http.StatusOK,
			wantContain: `"inherited":true`,
		},
		{
			name:        "lineage",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/5/lineage",
			wantStatus:  http.StatusOK,
			wantContain: `"spawn"`,
		},
		{
			name:        "patch finding",
			method:      http.MethodPatch,
			target:      "/api/exploration/findings/5",
			body:        `{"status":"confirmed"}`,
			wantStatus:  http.StatusOK,
			wantContain: `"status":"confirmed"`,
		},
		{
			name:        "delete finding",
			method:      http.MethodDelete,
			target:      "/api/exploration/findings/5",
			wantStatus:  http.StatusOK,
			wantContain: `"deleted":true`,
		},
		{
			name:        "deepen oversized body returns 413",
			method:      http.MethodPost,
			target:      "/api/exploration/findings/5/deepen",
			body:        `{"description":"` + strings.Repeat("x", 128) + `"}`,
			wantStatus:  http.StatusRequestEntityTooLarge,
			wantContain: `too large`,
		},
		{
			name:        "deepen conflict returns 409",
			method:      http.MethodPost,
			target:      "/api/exploration/findings/409/deepen",
			body:        `{"description":"retry"}`,
			wantStatus:  http.StatusConflict,
			wantContain: `"task is being deleted"`,
		},
		{
			name:        "deepen success",
			method:      http.MethodPost,
			target:      "/api/exploration/findings/5/deepen",
			body:        `{"description":"dig deeper"}`,
			wantStatus:  http.StatusOK,
			wantContain: `"intent_id":"22"`,
		},
		{
			name:        "static retests/active wins over :id/retests",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/retests/active",
			wantStatus:  http.StatusOK,
			wantContain: `"finding_id":"5"`,
		},
		{
			name:        "param :id/retests matches numeric id",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/5/retests",
			wantStatus:  http.StatusOK,
			wantContain: `"verdict":"fixed"`,
		},
		{
			name:        "start retest created returns 202",
			method:      http.MethodPost,
			target:      "/api/exploration/findings/5/retests",
			body:        `{"notes":"verify fix"}`,
			wantStatus:  http.StatusAccepted,
			wantContain: `"created":true`,
		},
		{
			name:        "start retest existing returns 200",
			method:      http.MethodPost,
			target:      "/api/exploration/findings/5/retests",
			body:        `{"notes":"existing"}`,
			wantStatus:  http.StatusOK,
			wantContain: `"created":false`,
		},
		{
			name:       "start retest over cap returns 413",
			method:     http.MethodPost,
			target:     "/api/exploration/findings/5/retests",
			body:       `{"notes":"` + strings.Repeat("x", 128) + `"}`,
			wantStatus: http.StatusRequestEntityTooLarge,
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
			if testCase.wantContentType != "" && rec.Header().Get("Content-Type") != testCase.wantContentType {
				t.Fatalf("Content-Type = %q, want %q", rec.Header().Get("Content-Type"), testCase.wantContentType)
			}
			if testCase.wantDisposition != "" && rec.Header().Get("Content-Disposition") != testCase.wantDisposition {
				t.Fatalf("Content-Disposition = %q, want %q", rec.Header().Get("Content-Disposition"), testCase.wantDisposition)
			}
		})
	}

	if gotExportQuery.Format != "md-zip" || !cleanedExport || !closedZip {
		t.Fatalf("expected export cleanup (%v) and zip close (%v); query=%+v", cleanedExport, closedZip, gotExportQuery)
	}
}

func TestFindingTrafficRoutesAndBodyDownload(t *testing.T) {
	var bodyClosed bool
	var gotRemoved bool
	var gotOrder []int64

	handler := NewFindingHandler(&stubFindingService{
		getTrafficFn: func(_ context.Context, findingID int64, contextTaskID string) (*FindingTraffic, error) {
			return &FindingTraffic{FindingID: findingID, Version: 1, Bindings: []FindingTrafficBinding{{ID: 11, FindingID: findingID, Role: "proof"}}}, nil
		},
		bindTrafficFn: func(_ context.Context, findingID int64, contextTaskID string, refs []TrafficRef) (*FindingTraffic, error) {
			if contextTaskID == "inherited" {
				return nil, &ServiceError{Kind: ErrForbidden, Message: "an inherited finding is read-only; change it in the source task"}
			}
			return &FindingTraffic{FindingID: findingID, Version: 2}, nil
		},
		updateTrafficFn: func(_ context.Context, findingID, bindingID int64, contextTaskID string, version int64, role, note *string, remove bool) (*FindingTraffic, error) {
			if version == 0 {
				return nil, &ServiceError{Kind: ErrConflict, Message: "conflict"}
			}
			gotRemoved = remove
			return &FindingTraffic{FindingID: findingID, Version: version + 1}, nil
		},
		reorderTrafficFn: func(_ context.Context, findingID int64, contextTaskID string, version int64, order []int64) (*FindingTraffic, error) {
			gotOrder = order
			return &FindingTraffic{FindingID: findingID, Version: version + 1}, nil
		},
		getTrafficDetailFn: func(_ context.Context, findingID, bindingID int64, contextTaskID string) (FindingTrafficDetail, error) {
			if bindingID == 404 {
				return FindingTrafficDetail{}, &ServiceError{Kind: ErrNotFound, Message: "the traffic evidence does not exist"}
			}
			return FindingTrafficDetail{
				Binding:  FindingTrafficBinding{ID: bindingID, FindingID: findingID},
				Response: EvidencePreview{Content: "HTTP-body", Total: 9, NextOffset: 9},
			}, nil
		},
		getTrafficPreviewFn: func(_ context.Context, findingID, bindingID int64, contextTaskID, side string, offset, length int64) (EvidencePreview, error) {
			if offset > 100 {
				return EvidencePreview{}, &ServiceError{Kind: ErrUnprocessable, Message: "offset is past the end of the body"}
			}
			return EvidencePreview{Content: "chunk", Offset: offset, Total: 100, NextOffset: offset + 5, Truncated: true}, nil
		},
		downloadTrafficBodyFn: func(_ context.Context, findingID, bindingID int64, contextTaskID, side string) (FindingTrafficBodyDownload, error) {
			return FindingTrafficBodyDownload{
				Reader:   bytesReadSeekCloser{Reader: bytes.NewReader([]byte("raw-binary")), closed: &bodyClosed},
				Length:   10,
				Filename: "evidence-11-response.bin",
			}, nil
		},
	})
	engine := newFindingTestEngine(handler)

	cases := []struct {
		name            string
		method          string
		target          string
		body            string
		wantStatus      int
		wantContain     string
		wantContentType string
		wantDisposition string
		wantLength      string
	}{
		{
			name:        "list traffic",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/5/traffic",
			wantStatus:  http.StatusOK,
			wantContain: `"id":"11"`,
		},
		{
			name:        "bind traffic requires refs",
			method:      http.MethodPost,
			target:      "/api/exploration/findings/5/traffic",
			body:        `{"traffic_refs":[]}`,
			wantStatus:  http.StatusBadRequest,
			wantContain: `"please select some traffic"`,
		},
		{
			name:        "bind traffic inherited returns 403",
			method:      http.MethodPost,
			target:      "/api/exploration/findings/5/traffic?context_task=inherited",
			body:        `{"traffic_refs":[{"traffic_id":"a"}]}`,
			wantStatus:  http.StatusForbidden,
			wantContain: `read-only`,
		},
		{
			name:        "bind traffic success",
			method:      http.MethodPost,
			target:      "/api/exploration/findings/5/traffic",
			body:        `{"traffic_refs":[{"traffic_id":"a"}]}`,
			wantStatus:  http.StatusOK,
			wantContain: `"version":2`,
		},
		{
			name:        "patch traffic version conflict returns 409",
			method:      http.MethodPatch,
			target:      "/api/exploration/findings/5/traffic/11",
			body:        `{"version":0,"note":"stale"}`,
			wantStatus:  http.StatusConflict,
			wantContain: `"conflict"`,
		},
		{
			name:        "delete traffic binding",
			method:      http.MethodDelete,
			target:      "/api/exploration/findings/5/traffic/11",
			body:        `{"version":1}`,
			wantStatus:  http.StatusOK,
			wantContain: `"version":2`,
		},
		{
			name:        "put order requires binding_ids",
			method:      http.MethodPut,
			target:      "/api/exploration/findings/5/traffic/order",
			body:        `{"version":1}`,
			wantStatus:  http.StatusBadRequest,
			wantContain: `"binding_ids is required"`,
		},
		{
			name:        "put order reorders bindings",
			method:      http.MethodPut,
			target:      "/api/exploration/findings/5/traffic/order",
			body:        `{"version":1,"binding_ids":["12","11"]}`,
			wantStatus:  http.StatusOK,
			wantContain: `"version":2`,
		},
		{
			name:        "traffic detail not found returns 404",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/5/traffic/404",
			wantStatus:  http.StatusNotFound,
			wantContain: `"the traffic evidence does not exist"`,
		},
		{
			name:        "traffic detail returns binding and previews",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/5/traffic/11",
			wantStatus:  http.StatusOK,
			wantContain: `"HTTP-body"`,
		},
		{
			name:        "traffic body preview past end returns 422",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/5/traffic/11/body?side=response&offset=200",
			wantStatus:  http.StatusUnprocessableEntity,
			wantContain: `"offset is past the end of the body"`,
		},
		{
			name:        "traffic body preview invalid offset returns 422",
			method:      http.MethodGet,
			target:      "/api/exploration/findings/5/traffic/11/body?offset=abc",
			wantStatus:  http.StatusUnprocessableEntity,
			wantContain: `parsing \"abc\"`,
		},
		{
			name:            "traffic body download streams binary with attachment headers",
			method:          http.MethodGet,
			target:          "/api/exploration/findings/5/traffic/11/body?side=response&download=1",
			wantStatus:      http.StatusOK,
			wantContain:     `raw-binary`,
			wantContentType: `application/octet-stream`,
			wantDisposition: `attachment; filename="evidence-11-response.bin"`,
			wantLength:      `10`,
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
			if testCase.wantContentType != "" && rec.Header().Get("Content-Type") != testCase.wantContentType {
				t.Fatalf("Content-Type = %q, want %q", rec.Header().Get("Content-Type"), testCase.wantContentType)
			}
			if testCase.wantDisposition != "" && rec.Header().Get("Content-Disposition") != testCase.wantDisposition {
				t.Fatalf("Content-Disposition = %q, want %q", rec.Header().Get("Content-Disposition"), testCase.wantDisposition)
			}
			if testCase.wantLength != "" && rec.Header().Get("Content-Length") != testCase.wantLength {
				t.Fatalf("Content-Length = %q, want %q", rec.Header().Get("Content-Length"), testCase.wantLength)
			}
		})
	}

	if !gotRemoved || len(gotOrder) != 2 || gotOrder[0] != 12 || gotOrder[1] != 11 || !bodyClosed {
		t.Fatalf("unexpected state: removed=%v order=%v bodyClosed=%v", gotRemoved, gotOrder, bodyClosed)
	}
}

func TestFindingHandlerRejectsInvalidPayloadAndBodyJSON(t *testing.T) {
	handler := NewFindingHandler(&stubFindingService{})
	engine := newFindingTestEngine(handler)

	req := httptest.NewRequest(http.MethodPatch, "/api/exploration/findings/5", strings.NewReader("{"))
	req.Header.Set("Authorization", "Bearer test-token")
	rec := httptest.NewRecorder()
	engine.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400; body=%s", rec.Code, rec.Body.String())
	}
	var errResp map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &errResp); err != nil || !strings.Contains(errResp["error"], "invalid JSON") {
		t.Fatalf("unexpected error JSON: %s", rec.Body.String())
	}
}
