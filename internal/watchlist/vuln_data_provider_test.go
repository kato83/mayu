//go:build integration

package watchlist

import (
	"context"
	"testing"
)

// A vulnerability_summary row with NULL severity_worst (valid per the OSV
// schema, where severity is optional) must not make the whole lookup fail.
func TestGetVulnDataForMatching_NullSeverity(t *testing.T) {
	env := setupTestStore(t)
	ctx := context.Background()

	for _, id := range []string{"UBUNTU-CVE-2024-9001", "CVE-2024-9002"} {
		if _, err := env.db.ExecContext(ctx,
			`INSERT INTO vulnerabilities (id, summary, modified) VALUES ($1, 'x', NOW())`, id); err != nil {
			t.Fatalf("insert vulnerability: %v", err)
		}
	}
	if _, err := env.db.ExecContext(ctx,
		`INSERT INTO vulnerability_summary (vulnerability_id, severity_worst) VALUES ('UBUNTU-CVE-2024-9001', NULL), ('CVE-2024-9002', 4)`); err != nil {
		t.Fatalf("insert summary: %v", err)
	}

	p := NewPostgresVulnDataProvider(env.db)
	got, err := p.GetVulnDataForMatching(ctx, []string{"UBUNTU-CVE-2024-9001", "CVE-2024-9002"})
	if err != nil {
		t.Fatalf("GetVulnDataForMatching: %v", err)
	}
	sev := map[string]int{}
	for _, vd := range got {
		sev[vd.ID] = vd.SeverityWorst
	}
	if sev["UBUNTU-CVE-2024-9001"] != 0 || sev["CVE-2024-9002"] != 4 {
		t.Errorf("unexpected severities: %v", sev)
	}
}
