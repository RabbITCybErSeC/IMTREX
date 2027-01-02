//go:build race

package db

import "testing"

func TestAssetDSLScale50k(t *testing.T) {
	t.Skip("50k latency assertion runs without the race detector")
}
