package db

import (
	"fmt"
	"testing"
	"time"
)

// TestStripHostPort covers the ip:port / [ipv6]:port stripping used by the
// ip/cidr scope path so a target like "10.0.188.136:3000" no longer 404s.
func TestStripHostPort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},       // the reported IP case
		{"10.0.188.136", "10.0.188.136"},            // bare IPv4 unchanged
		{"[2001:db8::1]:8080", "2001:db8::1"},       // bracketed IPv6 + port
		{"2001:db8::1", "2001:db8::1"},              // bare IPv6 unchanged (has colons)
		{" 1.2.3.4:80 ", "1.2.3.4"},                 // trims surrounding space
		{"example.com:443", "example.com"},          // domain + port → bare host
		{"api.example.com:8080", "api.example.com"}, // subdomain + port
		{"example.com", "example.com"},              // bare domain unchanged
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestScopeCanonicalHostPrefix(t *testing.T) {
	cases := []struct {
		input       string
		wantKind    string
		wantNetwork string
	}{
		{"198.51.100.7", "ip", "198.51.100.7/32"},
		{"198.51.100.7/32", "ip", "198.51.100.7/32"},
		{"198.51.100.0/24", "cidr", "198.51.100.0/24"},
		{"2001:db8::7", "ip", "2001:db8::7/128"},
		{"2001:db8::7/128", "ip", "2001:db8::7/128"},
		{"2001:db8::/64", "cidr", "2001:db8::/64"},
		{"::ffff:0:0/96", "cidr", "::ffff:0.0.0.0/96"},
	}
	for _, testCase := range cases {
		kind, network, err := canonicalScopeNetwork(testCase.input)
		if err != nil {
			t.Fatalf("canonicalScopeNetwork(%q): %v", testCase.input, err)
		}
		if kind != testCase.wantKind || network != testCase.wantNetwork {
			t.Fatalf("canonicalScopeNetwork(%q) = (%q, %q), want (%q, %q)",
				testCase.input, kind, network, testCase.wantKind, testCase.wantNetwork)
		}
	}
}

func TestScopeApprovalCanonicalizesAndHidesCoveredIPs(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	assets := d.Assets()

	task, err := d.CreateTaskWithOptions("scope approval", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	pending, err := assets.AddAgentScope(task.ID, "cidr", "198.51.100.7/32", "agent discovery", "agent")
	if err != nil {
		t.Fatal(err)
	}
	if pending.Kind != "ip" || pending.Net != "198.51.100.7/32" || pending.ApprovedByOperator || !pending.Expanded {
		t.Fatalf("agent scope = %+v", pending)
	}
	if _, err := assets.ApproveTaskScope(task.ID, []int64{pending.ID}, false); err != nil {
		t.Fatal(err)
	}
	rows, err := assets.ListTaskScope(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Kind != "ip" || !rows[0].ApprovedByOperator {
		t.Fatalf("approved rows = %+v", rows)
	}

	networkTask, err := d.CreateTaskWithOptions("scope banner", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(networkTask.ID) })
	if _, err := assets.AddAgentScope(networkTask.ID, "cidr", "203.0.113.0/24", "operator scope", "manual"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(networkTask.ID, "ip", "203.0.113.5", "agent discovery", "agent"); err != nil {
		t.Fatal(err)
	}
	summary, err := assets.TaskScopeApprovalSummary(networkTask.ID)
	if err != nil {
		t.Fatal(err)
	}
	if summary.PendingCount != 0 || len(summary.Pending) != 0 {
		t.Fatalf("covered pending row was not hidden: %+v", summary)
	}
}

func TestCompanyEgressSnapshotAndInheritance(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()
	companies := d.Companies()
	assets := d.Assets()
	stamp := time.Now().UnixNano()

	companyID, _, err := companies.UpsertCompany(fmt.Sprintf("Egress Snapshot Co %d", stamp), "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = companies.DeleteCompany(companyID) })
	if _, _, invalid, errs := companies.AddScopeInputs(companyID, []ScopeInput{
		{Kind: "domain", Value: fmt.Sprintf("egress-%d.example", stamp)},
		{Kind: "ip", Value: "198.51.100.20"},
		{Kind: "icp", Value: fmt.Sprintf("ICP-%d", stamp)},
	}, "test"); invalid != 0 || len(errs) != 0 {
		t.Fatalf("add company scope: invalid=%d errors=%v", invalid, errs)
	}
	if err := companies.ApproveCompanyScopeInputs(companyID, []ScopeInput{
		{Kind: "domain", Value: fmt.Sprintf("egress-%d.example", stamp)},
	}); err != nil {
		t.Fatal(err)
	}

	parent, err := d.CreateTaskWithOptions("egress parent", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(parent.ID) })
	link, err := assets.AddAgentScope(parent.ID, "company", fmt.Sprint(companyID), "operator link", "manual")
	if err != nil {
		t.Fatal(err)
	}
	snapshots, err := assets.ListTaskEgressSnapshots(parent.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshots) != 1 || snapshots[0].Kind != "domain" || snapshots[0].Value != fmt.Sprintf("egress-%d.example", stamp) {
		t.Fatalf("partial approved snapshot = %+v", snapshots)
	}

	if err := companies.ApproveAllCompanyScope(companyID); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.ApproveTaskScope(parent.ID, []int64{link.ID}, false); err != nil {
		t.Fatal(err)
	}
	snapshots, err = assets.ListTaskEgressSnapshots(parent.ID)
	if err != nil || len(snapshots) != 2 {
		t.Fatalf("re-approved snapshot = %+v err=%v", snapshots, err)
	}

	linkedTask, err := d.CreateTaskWithOptions("egress linked", "goal", TaskCreateOptions{CompanyIDs: []int64{companyID}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(linkedTask.ID) })
	linkedRows, err := assets.ListTaskScope(linkedTask.ID)
	if err != nil || len(linkedRows) != 1 || !linkedRows[0].ApprovedByOperator {
		t.Fatalf("created task company link = %+v err=%v", linkedRows, err)
	}
	linkedSnapshots, err := assets.ListTaskEgressSnapshots(linkedTask.ID)
	if err != nil || len(linkedSnapshots) != 2 {
		t.Fatalf("created task snapshot = %+v err=%v", linkedSnapshots, err)
	}

	child, err := d.CreateTaskWithOptions("egress child", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(child.ID) })
	if err := d.SetParentRef(child.ID, fmt.Sprint(parent.ID)); err != nil {
		t.Fatal(err)
	}
	childRows, err := assets.ListTaskScope(child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(childRows) != 1 || childRows[0].Kind != "company" || !childRows[0].ApprovedByOperator {
		t.Fatalf("inherited child scope = %+v", childRows)
	}
	childSnapshots, err := assets.ListTaskEgressSnapshots(child.ID)
	if err != nil || len(childSnapshots) != 2 {
		t.Fatalf("inherited child snapshot = %+v err=%v", childSnapshots, err)
	}

	if _, err := assets.DeleteTaskScope(parent.ID, link.ID); err != nil {
		t.Fatal(err)
	}
	snapshots, err = assets.ListTaskEgressSnapshots(parent.ID)
	if err != nil || len(snapshots) != 0 {
		t.Fatalf("removed company snapshot = %+v err=%v", snapshots, err)
	}
}
