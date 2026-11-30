//go:build integration

package regfish

import (
	"context"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

// TestIntegration runs against the live regfish API and writes real records.
// It only touches names below "libdns-test" in the given zone and removes them
// again. Run it with:
//
//	RF_API_KEY=... RF_TEST_ZONE=example.com go test -tags integration -run TestIntegration -v
func TestIntegration(t *testing.T) {
	apiKey, zone := os.Getenv("RF_API_KEY"), os.Getenv("RF_TEST_ZONE")
	if apiKey == "" || zone == "" {
		t.Skip("RF_API_KEY and RF_TEST_ZONE are not set")
	}
	provider := &Provider{APIToken: apiKey}
	ctx := context.Background()

	const host = "libdns-test"
	ownRecords := func() []libdns.RR {
		t.Helper()
		all, err := provider.GetRecords(ctx, zone)
		if err != nil {
			t.Fatalf("GetRecords: %v", err)
		}
		var own []libdns.RR
		for _, record := range all {
			rr := record.RR()
			if rr.Name == host || len(rr.Name) > len(host) && rr.Name[len(rr.Name)-len(host)-1:] == "."+host {
				own = append(own, rr)
			}
		}
		return own
	}
	cleanup := func() {
		for _, rr := range ownRecords() {
			if _, err := provider.DeleteRecords(ctx, zone, []libdns.Record{libdns.RR{Name: rr.Name}}); err != nil {
				t.Errorf("cleanup of %s: %v", rr.Name, err)
			}
		}
	}
	if left := ownRecords(); len(left) != 0 {
		t.Fatalf("zone already holds test records, refusing to run: %+v", left)
	}
	t.Cleanup(cleanup)

	records := []libdns.Record{
		libdns.Address{Name: host, IP: netip.MustParseAddr("192.0.2.1"), TTL: time.Minute},
		libdns.Address{Name: host, IP: netip.MustParseAddr("2001:db8::1"), TTL: time.Minute},
		libdns.TXT{Name: host, Text: "libdns integration test", TTL: time.Minute},
		libdns.MX{Name: host, Preference: 10, Target: "mail.example.org.", TTL: time.Minute},
		libdns.SRV{Service: "imaps", Transport: "tcp", Name: host, Priority: 0, Weight: 5, Port: 993, Target: "mail.example.org.", TTL: time.Minute},
		libdns.CAA{Name: host, Flags: 0, Tag: "issue", Value: "letsencrypt.org", TTL: time.Minute},
	}

	created, err := provider.AppendRecords(ctx, zone, records)
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if len(created) != len(records) {
		t.Fatalf("expected %d created records, got %d", len(records), len(created))
	}
	for i, record := range created {
		want, got := records[i].RR(), record.RR()
		if got.Name != want.Name || got.Type != want.Type || got.Data != want.Data || got.TTL != want.TTL {
			t.Errorf("round trip changed the record\n got: %+v\nwant: %+v", got, want)
		}
	}
	if own := ownRecords(); len(own) != len(records) {
		t.Fatalf("expected %d records in the zone, got %d", len(records), len(own))
	}

	// Replace the A RRset: one address changes, the AAAA record stays.
	set, err := provider.SetRecords(ctx, zone, []libdns.Record{
		libdns.Address{Name: host, IP: netip.MustParseAddr("192.0.2.2"), TTL: 2 * time.Minute},
	})
	if err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if len(set) != 1 || set[0].RR().Data != "192.0.2.2" || set[0].RR().TTL != 2*time.Minute {
		t.Fatalf("unexpected SetRecords result: %+v", set)
	}
	if own := ownRecords(); len(own) != len(records) {
		t.Fatalf("SetRecords changed the number of records to %d", len(own))
	}

	deleted, err := provider.DeleteRecords(ctx, zone, []libdns.Record{
		libdns.MX{Name: host, Preference: 10, Target: "mail.example.org."},
		libdns.TXT{Name: host, Text: "not there"},
	})
	if err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	if len(deleted) != 1 {
		t.Fatalf("expected 1 deleted record, got %d", len(deleted))
	}

	cleanup()
	if left := ownRecords(); len(left) != 0 {
		t.Fatalf("records left after cleanup: %+v", left)
	}
}
