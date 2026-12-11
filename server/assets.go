package server

import (
	"encoding/json"
	"fmt"

	"github.com/RabbITCybErSeC/IMTREX/db"
)

// companyScopeInputs accepts both the new [{kind,value}] contract and the
// historical ["example.com","203.0.113.10"] contract.
type companyScopeInputs []db.ScopeInput

const maxCompanyMutationBodyBytes = 2 << 20

func (items *companyScopeInputs) UnmarshalJSON(data []byte) error {
	var rawItems []json.RawMessage
	if err := json.Unmarshal(data, &rawItems); err != nil {
		return err
	}
	out := make([]db.ScopeInput, 0, len(rawItems))
	for i, raw := range rawItems {
		var legacy string
		if err := json.Unmarshal(raw, &legacy); err == nil {
			out = append(out, db.ScopeInput{Value: legacy})
			continue
		}
		var structured db.ScopeInput
		if err := json.Unmarshal(raw, &structured); err != nil {
			return fmt.Errorf("scope[%d] must be a string or {kind,value}", i)
		}
		out = append(out, structured)
	}
	*items = out
	return nil
}

// assetStore returns the asset store.
func (s *Server) assetStore() *db.AssetStore {
	if s.m.pg == nil {
		return nil
	}
	return s.m.pg.Assets()
}

// =====================================================================
// GET /api/companies
// =====================================================================

// =====================================================================
// POST /api/companies
// =====================================================================

// =====================================================================
// GET /api/companies/{id}
// =====================================================================

// =====================================================================
// POST /api/companies/{id}/scope
// =====================================================================

// =====================================================================
// DELETE /api/companies/{id}
// =====================================================================

// =====================================================================
// POST /api/companies/reattribute
// =====================================================================

// =====================================================================
// GET /api/assets
// =====================================================================

const (
	defaultAssetPageSize = 50
	maxAssetPageSize     = 200
)

// =====================================================================
// GET /api/assets/counts
// =====================================================================

// =====================================================================
// DELETE /api/assets
// =====================================================================

// =====================================================================
// POST /api/assets
// =====================================================================
