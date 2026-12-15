package regfish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/libdns/libdns"
)

const testZone = "example.com."

// fakeAPI is an in-memory stand-in for the regfish record endpoints. It keeps
// records in the shape the real API returns and rejects exact duplicates.
type fakeAPI struct {
	mu      sync.Mutex
	nextID  int
	records []map[string]any
	// calls counts the write requests by method.
	calls map[string]int
	// intercept, when set, sees every request first and answers it itself by
	// returning true.
	intercept func(w http.ResponseWriter, r *http.Request) bool
}

func newFakeAPI(t *testing.T) (*fakeAPI, *Provider) {
	t.Helper()
	api := &fakeAPI{nextID: 100, calls: make(map[string]int)}
	srv := httptest.NewServer(api)
	t.Cleanup(srv.Close)
	return api, &Provider{APIToken: "test-key", baseURL: srv.URL}
}

func (f *fakeAPI) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.intercept != nil && f.intercept(w, r) {
		return
	}
	if r.Header.Get("x-api-key") != "test-key" {
		writeEnvelope(w, http.StatusUnauthorized, nil, "Unauthorized")
		return
	}
	if r.Method != http.MethodGet {
		f.calls[r.Method]++
	}

	path := strings.Trim(r.URL.Path, "/")
	switch {
	case r.Method == http.MethodGet && strings.HasPrefix(path, "dns/") && strings.HasSuffix(path, "/rr"):
		writeEnvelope(w, http.StatusOK, f.records, "")
	case r.Method == http.MethodPost && path == "dns/rr":
		record := decodeBody(r)
		if f.find(record) >= 0 {
			writeEnvelope(w, http.StatusExpectationFailed, nil, "Resource record already exists")
			return
		}
		f.nextID++
		record["id"] = f.nextID
		f.records = append(f.records, record)
		writeEnvelope(w, http.StatusOK, record, "")
	case strings.HasPrefix(path, "dns/rr/"):
		id, _ := strconv.Atoi(strings.TrimPrefix(path, "dns/rr/"))
		index := -1
		for i, record := range f.records {
			if record["id"] == id {
				index = i
			}
		}
		if index < 0 {
			writeEnvelope(w, http.StatusNotFound, nil, "DNS record not found")
			return
		}
		switch r.Method {
		case http.MethodPatch:
			record := decodeBody(r)
			if other := f.find(record); other >= 0 && other != index {
				writeEnvelope(w, http.StatusExpectationFailed, nil, "Resource record already exists")
				return
			}
			record["id"] = id
			f.records[index] = record
			writeEnvelope(w, http.StatusOK, record, "")
		case http.MethodDelete:
			f.records = append(f.records[:index], f.records[index+1:]...)
			writeEnvelope(w, http.StatusOK, nil, "")
		}
	default:
		writeEnvelope(w, http.StatusNotFound, nil, "not found")
	}
}

// find returns the index of a record the API would take for the same one. Like
// the server it keys an MX on name, type and target, and every other type on
// its whole value: a CAA on flags, tag and value, an SRV on all four fields, a
// TLSA on all four fields.
func (f *fakeAPI) find(record map[string]any) int {
	key := identityKey(record)
	for i, other := range f.records {
		if identityKey(other) == key {
			return i
		}
	}
	return -1
}

func identityKey(record map[string]any) string {
	key := fmt.Sprint(record["name"], " ", record["type"], " ", record["data"])
	if record["type"] != "MX" {
		for _, field := range []string{"priority", "weight", "port", "flags", "tag", "usage", "selector", "matching_type"} {
			key += fmt.Sprint(" ", record[field])
		}
	}
	return key
}

// seed stores a record as if it had been created earlier.
func (f *fakeAPI) seed(record map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.nextID++
	record["id"] = f.nextID
	if _, ok := record["ttl"]; !ok {
		record["ttl"] = 600
	}
	f.records = append(f.records, record)
}

// summary lists the stored records as sorted "name type data" lines.
func (f *fakeAPI) summary() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	lines := make([]string, 0, len(f.records))
	for _, record := range f.records {
		lines = append(lines, record["name"].(string)+" "+record["type"].(string)+" "+record["data"].(string))
	}
	sort.Strings(lines)
	return lines
}

func decodeBody(r *http.Request) map[string]any {
	var record map[string]any
	decoder := json.NewDecoder(r.Body)
	decoder.UseNumber()
	_ = decoder.Decode(&record)
	// Normalize numbers to int so stored and compared values share one type.
	for key, value := range record {
		if number, ok := value.(json.Number); ok {
			n, _ := number.Int64()
			record[key] = int(n)
		}
	}
	if _, ok := record["ttl"]; !ok {
		record["ttl"] = 86400
	}
	return record
}

func writeEnvelope(w http.ResponseWriter, status int, response any, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	envelope := map[string]any{"success": status < 400, "code": 0}
	if response != nil {
		envelope["response"] = response
	}
	if message != "" {
		envelope["message"] = message
		envelope["error"] = message
	}
	_ = json.NewEncoder(w).Encode(envelope)
}

func equalLines(t *testing.T, got, want []string) {
	t.Helper()
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("zone content differs\n got: %q\nwant: %q", got, want)
	}
}

func TestAppendSendsStructuredFields(t *testing.T) {
	api, provider := newFakeAPI(t)
	ctx := context.Background()

	input := []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.10"), TTL: 5 * time.Minute},
		libdns.TXT{Name: "@", Text: "v=spf1 -all"},
		libdns.MX{Name: "@", Preference: 10, Target: "mail.example.org."},
		libdns.SRV{Service: "imaps", Transport: "tcp", Name: "@", Priority: 0, Weight: 5, Port: 993, Target: "mail.example.org"},
		libdns.CAA{Name: "@", Flags: 0, Tag: "issue", Value: "letsencrypt.org"},
		libdns.CNAME{Name: "alias", Target: "target.example.org"},
	}
	created, err := provider.AppendRecords(ctx, testZone, input)
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	if len(created) != len(input) {
		t.Fatalf("expected %d created records, got %d", len(input), len(created))
	}

	equalLines(t, api.summary(), []string{
		"www.example.com. A 192.0.2.10",
		"example.com. TXT v=spf1 -all",
		"example.com. MX mail.example.org.",
		"_imaps._tcp.example.com. SRV mail.example.org.",
		"example.com. CAA letsencrypt.org",
		"alias.example.com. CNAME target.example.org.",
	})

	stored := make(map[string]map[string]any)
	for _, record := range api.records {
		stored[record["type"].(string)] = record
	}
	if stored["A"]["ttl"] != 300 {
		t.Errorf("A: expected ttl 300, got %v", stored["A"]["ttl"])
	}
	if stored["MX"]["priority"] != 10 {
		t.Errorf("MX: expected priority 10, got %v", stored["MX"]["priority"])
	}
	srv := stored["SRV"]
	if srv["priority"] != 0 || srv["weight"] != 5 || srv["port"] != 993 {
		t.Errorf("SRV: expected priority 0, weight 5, port 993, got %v %v %v", srv["priority"], srv["weight"], srv["port"])
	}
	if stored["CAA"]["flags"] != 0 || stored["CAA"]["tag"] != "issue" {
		t.Errorf("CAA: expected flags 0 and tag issue, got %v %v", stored["CAA"]["flags"], stored["CAA"]["tag"])
	}
}

func TestGenericRRIsParsedBeforeSending(t *testing.T) {
	api, provider := newFakeAPI(t)

	_, err := provider.AppendRecords(context.Background(), testZone, []libdns.Record{
		libdns.RR{Name: "@", Type: "MX", Data: "20 mx.example.org."},
	})
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	record := api.records[0]
	if record["data"] != "mx.example.org." || record["priority"] != 20 {
		t.Fatalf("expected target and priority in separate fields, got data=%v priority=%v", record["data"], record["priority"])
	}
}

func TestGetRecordsReturnsTypedRecords(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "example.com.", "type": "MX", "data": "mail.example.org.", "priority": 10})
	api.seed(map[string]any{"name": "@", "type": "TXT", "data": "apex"})
	api.seed(map[string]any{"name": "_imaps._tcp.host.example.com.", "type": "SRV", "data": "mail.example.org.", "priority": 1, "weight": 2, "port": 993})
	api.seed(map[string]any{"name": "example.com.", "type": "CAA", "data": "letsencrypt.org", "flags": 0, "tag": "issue"})
	api.seed(map[string]any{"name": "www.example.com.", "type": "AAAA", "data": "2001:db8::1"})
	api.seed(map[string]any{"name": "_25._tcp.mail.example.com.", "type": "TLSA", "data": "abcd", "usage": 3, "selector": 1, "matching_type": 1})

	records, err := provider.GetRecords(context.Background(), testZone)
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if len(records) != 6 {
		t.Fatalf("expected 6 records, got %d", len(records))
	}

	mx, ok := records[0].(libdns.MX)
	if !ok || mx.Name != "@" || mx.Preference != 10 || mx.Target != "mail.example.org." {
		t.Errorf("MX: unexpected %#v", records[0])
	}
	if txt, ok := records[1].(libdns.TXT); !ok || txt.Name != "@" || txt.Text != "apex" {
		t.Errorf("TXT at an apex reported as @: unexpected %#v", records[1])
	}
	srv, ok := records[2].(libdns.SRV)
	if !ok || srv.Service != "imaps" || srv.Transport != "tcp" || srv.Name != "host" || srv.Port != 993 || srv.Weight != 2 || srv.Priority != 1 {
		t.Errorf("SRV: unexpected %#v", records[2])
	}
	if caa, ok := records[3].(libdns.CAA); !ok || caa.Tag != "issue" || caa.Value != "letsencrypt.org" {
		t.Errorf("CAA: unexpected %#v", records[3])
	}
	if address, ok := records[4].(libdns.Address); !ok || address.Name != "www" || address.IP != netip.MustParseAddr("2001:db8::1") {
		t.Errorf("AAAA: unexpected %#v", records[4])
	}
	if tlsa, ok := records[5].(libdns.RR); !ok || tlsa.Type != "TLSA" || tlsa.Data != "3 1 1 abcd" {
		t.Errorf("TLSA: unexpected %#v", records[5])
	}
}

func TestRecordWithEmptyNameDoesNotPanic(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "", "type": "TXT", "data": "odd"})

	records, err := provider.GetRecords(context.Background(), testZone)
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if len(records) != 1 || records[0].RR().Name != "@" {
		t.Fatalf("expected one record at the apex, got %#v", records)
	}
}

func TestSetRecordsReplacesTheRRset(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "www.example.com.", "type": "A", "data": "192.0.2.1"})
	api.seed(map[string]any{"name": "www.example.com.", "type": "A", "data": "192.0.2.2"})
	api.seed(map[string]any{"name": "www.example.com.", "type": "A", "data": "192.0.2.3"})
	api.seed(map[string]any{"name": "www.example.com.", "type": "TXT", "data": "keep me"})
	api.seed(map[string]any{"name": "other.example.com.", "type": "A", "data": "192.0.2.1"})

	set, err := provider.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.2")},
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.9")},
	})
	if err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if len(set) != 2 {
		t.Fatalf("expected 2 records set, got %d", len(set))
	}

	equalLines(t, api.summary(), []string{
		"www.example.com. A 192.0.2.2",
		"www.example.com. A 192.0.2.9",
		"www.example.com. TXT keep me",
		"other.example.com. A 192.0.2.1",
	})
	// One stale record is rewritten in place, the other one deleted.
	if api.calls[http.MethodPatch] != 1 || api.calls[http.MethodDelete] != 1 || api.calls[http.MethodPost] != 0 {
		t.Errorf("expected 1 PATCH, 1 DELETE, 0 POST, got %v", api.calls)
	}
}

func TestSetRecordsUpdatesSingleRecordInPlace(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "example.com.", "type": "MX", "data": "old.example.org.", "priority": 10})

	_, err := provider.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.MX{Name: "@", Preference: 20, Target: "new.example.org."},
	})
	if err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	equalLines(t, api.summary(), []string{"example.com. MX new.example.org."})
	if api.records[0]["priority"] != 20 {
		t.Errorf("expected priority 20, got %v", api.records[0]["priority"])
	}
	if api.calls[http.MethodPatch] != 1 || len(api.calls) != 1 {
		t.Errorf("expected exactly one PATCH, got %v", api.calls)
	}
}

func TestSetRecordsLeavesIdenticalRecordsAlone(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "www.example.com.", "type": "A", "data": "192.0.2.1", "ttl": 600})

	// No TTL in the input: the stored TTL stays.
	if _, err := provider.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.1")},
	}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if len(api.calls) != 0 {
		t.Fatalf("expected no write, got %v", api.calls)
	}

	// A different TTL is applied.
	if _, err := provider.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.1"), TTL: 2 * time.Minute},
	}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if api.records[0]["ttl"] != 120 || api.calls[http.MethodPatch] != 1 {
		t.Fatalf("expected the TTL to be patched to 120, got ttl=%v calls=%v", api.records[0]["ttl"], api.calls)
	}
}

func TestDeleteRecords(t *testing.T) {
	seed := func(api *fakeAPI) {
		api.seed(map[string]any{"name": "_acme-challenge.example.com.", "type": "TXT", "data": "one", "ttl": 60})
		api.seed(map[string]any{"name": "_acme-challenge.example.com.", "type": "TXT", "data": "two", "ttl": 60})
		api.seed(map[string]any{"name": "_acme-challenge.example.com.", "type": "CNAME", "data": "x.example.org.", "ttl": 60})
		api.seed(map[string]any{"name": "example.com.", "type": "MX", "data": "Mail.Example.org.", "priority": 10, "ttl": 60})
	}

	tests := []struct {
		name        string
		input       libdns.Record
		wantDeleted int
		wantLeft    []string
	}{
		{
			name:        "exact value",
			input:       libdns.TXT{Name: "_acme-challenge", Text: "one"},
			wantDeleted: 1,
			wantLeft:    []string{"_acme-challenge.example.com. TXT two", "_acme-challenge.example.com. CNAME x.example.org.", "example.com. MX Mail.Example.org."},
		},
		{
			name:        "empty value matches every record of the type",
			input:       libdns.RR{Name: "_acme-challenge", Type: "TXT"},
			wantDeleted: 2,
			wantLeft:    []string{"_acme-challenge.example.com. CNAME x.example.org.", "example.com. MX Mail.Example.org."},
		},
		{
			name:        "empty type and value match the whole name",
			input:       libdns.RR{Name: "_acme-challenge"},
			wantDeleted: 3,
			wantLeft:    []string{"example.com. MX Mail.Example.org."},
		},
		{
			name:        "different TTL does not match",
			input:       libdns.TXT{Name: "_acme-challenge", Text: "one", TTL: time.Hour},
			wantDeleted: 0,
			wantLeft:    []string{"_acme-challenge.example.com. TXT one", "_acme-challenge.example.com. TXT two", "_acme-challenge.example.com. CNAME x.example.org.", "example.com. MX Mail.Example.org."},
		},
		{
			name:        "missing record is ignored",
			input:       libdns.TXT{Name: "_acme-challenge", Text: "absent"},
			wantDeleted: 0,
			wantLeft:    []string{"_acme-challenge.example.com. TXT one", "_acme-challenge.example.com. TXT two", "_acme-challenge.example.com. CNAME x.example.org.", "example.com. MX Mail.Example.org."},
		},
		{
			name:        "host names compare without case and trailing dot",
			input:       libdns.MX{Name: "@", Preference: 10, Target: "mail.example.org"},
			wantDeleted: 1,
			wantLeft:    []string{"_acme-challenge.example.com. TXT one", "_acme-challenge.example.com. TXT two", "_acme-challenge.example.com. CNAME x.example.org."},
		},
		{
			name:        "different priority does not match",
			input:       libdns.MX{Name: "@", Preference: 20, Target: "mail.example.org."},
			wantDeleted: 0,
			wantLeft:    []string{"_acme-challenge.example.com. TXT one", "_acme-challenge.example.com. TXT two", "_acme-challenge.example.com. CNAME x.example.org.", "example.com. MX Mail.Example.org."},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			api, provider := newFakeAPI(t)
			seed(api)
			deleted, err := provider.DeleteRecords(context.Background(), testZone, []libdns.Record{tt.input})
			if err != nil {
				t.Fatalf("DeleteRecords: %v", err)
			}
			if len(deleted) != tt.wantDeleted {
				t.Errorf("expected %d deleted records, got %d", tt.wantDeleted, len(deleted))
			}
			equalLines(t, api.summary(), tt.wantLeft)
		})
	}
}

func TestZoneWithoutTrailingDot(t *testing.T) {
	api, provider := newFakeAPI(t)

	if _, err := provider.AppendRecords(context.Background(), "example.com", []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "value"},
	}); err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	equalLines(t, api.summary(), []string{"_acme-challenge.example.com. TXT value"})
}

func TestAPIErrorMessageReachesTheCaller(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "www.example.com.", "type": "TXT", "data": "dup"})

	_, err := provider.AppendRecords(context.Background(), testZone, []libdns.Record{
		libdns.TXT{Name: "www", Text: "dup"},
	})
	if err == nil {
		t.Fatal("expected an error for the duplicate record")
	}
	if !strings.Contains(err.Error(), "417") || !strings.Contains(err.Error(), "already exists") {
		t.Fatalf("expected status and API message in the error, got %q", err.Error())
	}
}

func TestJSONKey(t *testing.T) {
	var provider Provider
	if err := json.Unmarshal([]byte(`{"api_token": "secret"}`), &provider); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if provider.APIToken != "secret" {
		t.Fatalf("expected token %q, got %q", "secret", provider.APIToken)
	}
}

// The provider is embedded by other modules, for example by the Caddy module.
// It must not take over the JSON decoding of the embedding type.
func TestEmbeddingKeepsItsOwnFields(t *testing.T) {
	type wrapper struct {
		*Provider
		Zone string `json:"zone"`
	}
	var w wrapper
	if err := json.Unmarshal([]byte(`{"api_token": "secret", "zone": "example.com"}`), &w); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if w.Provider == nil || w.APIToken != "secret" || w.Zone != "example.com" {
		t.Fatalf("unexpected result: provider=%v zone=%q", w.Provider, w.Zone)
	}
}

func TestRecordWithoutNameIsRejected(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "example.com.", "type": "MX", "data": "mail.example.org.", "priority": 10})
	api.seed(map[string]any{"name": "example.com.", "type": "TXT", "data": "v=spf1 -all"})
	ctx := context.Background()

	// A zero value would otherwise match every record at the apex.
	if _, err := provider.DeleteRecords(ctx, testZone, []libdns.Record{libdns.RR{}}); err == nil {
		t.Error("DeleteRecords accepted a record without a name")
	}
	if _, err := provider.SetRecords(ctx, testZone, []libdns.Record{libdns.RR{Type: "TXT", Data: "x"}}); err == nil {
		t.Error("SetRecords accepted a record without a name")
	}
	if _, err := provider.AppendRecords(ctx, testZone, []libdns.Record{libdns.TXT{Text: "x"}}); err == nil {
		t.Error("AppendRecords accepted a record without a name")
	}
	if len(api.calls) != 0 || len(api.records) != 2 {
		t.Fatalf("zone was modified: calls=%v records=%d", api.calls, len(api.records))
	}
}

func TestInvalidInputWritesNothing(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "www.example.com.", "type": "TXT", "data": "one"})

	// The first record is valid, the second one is not: nothing may happen.
	if _, err := provider.DeleteRecords(context.Background(), testZone, []libdns.Record{
		libdns.TXT{Name: "www", Text: "one"},
		libdns.RR{},
	}); err == nil {
		t.Fatal("expected an error")
	}
	if len(api.calls) != 0 {
		t.Fatalf("expected no write, got %v", api.calls)
	}
}

func TestNamesOutsideTheZoneAreRejected(t *testing.T) {
	api, provider := newFakeAPI(t)
	ctx := context.Background()

	for _, name := range []string{"www.other.org.", "notexample.com.", "www.notexample.com."} {
		if _, err := provider.AppendRecords(ctx, testZone, []libdns.Record{libdns.TXT{Name: name, Text: "x"}}); err == nil {
			t.Errorf("AppendRecords accepted %q for zone %q", name, testZone)
		}
	}
	if len(api.calls) != 0 {
		t.Fatalf("expected no write, got %v", api.calls)
	}

	// An absolute name inside the zone is fine.
	if _, err := provider.AppendRecords(ctx, testZone, []libdns.Record{libdns.TXT{Name: "www.example.com.", Text: "x"}}); err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
}

// The API answers a request for a sub-domain with the whole zone that contains
// it. The provider must stay inside the zone it was asked for.
func TestSubZoneOnlySeesItsOwnRecords(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "example.com.", "type": "TXT", "data": "apex"})
	api.seed(map[string]any{"name": "www.example.com.", "type": "TXT", "data": "sibling"})
	api.seed(map[string]any{"name": "sub.example.com.", "type": "TXT", "data": "sub apex"})
	api.seed(map[string]any{"name": "host.sub.example.com.", "type": "TXT", "data": "inside"})
	api.seed(map[string]any{"name": "notsub.example.com.", "type": "TXT", "data": "lookalike"})
	ctx := context.Background()

	records, err := provider.GetRecords(ctx, "sub.example.com.")
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	var names []string
	for _, record := range records {
		names = append(names, record.RR().Name)
	}
	if strings.Join(names, ",") != "@,host" {
		t.Fatalf("expected the records @ and host, got %q", names)
	}

	// "@" of the sub-zone must not reach the apex of the containing zone.
	if _, err := provider.DeleteRecords(ctx, "sub.example.com.", []libdns.Record{libdns.RR{Name: "@"}}); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	equalLines(t, api.summary(), []string{
		"example.com. TXT apex",
		"www.example.com. TXT sibling",
		"host.sub.example.com. TXT inside",
		"notsub.example.com. TXT lookalike",
	})
}

func TestZoneNameIsCaseInsensitive(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "www.example.com.", "type": "TXT", "data": "x"})

	records, err := provider.GetRecords(context.Background(), "Example.COM.")
	if err != nil {
		t.Fatalf("GetRecords: %v", err)
	}
	if len(records) != 1 || records[0].RR().Name != "www" {
		t.Fatalf("expected the relative name www, got %#v", records)
	}
}

func TestSRVAtTheApexWithEmptyName(t *testing.T) {
	api, provider := newFakeAPI(t)

	if _, err := provider.AppendRecords(context.Background(), testZone, []libdns.Record{
		libdns.SRV{Service: "imaps", Transport: "tcp", Priority: 1, Weight: 1, Port: 993, Target: "mail.example.org."},
	}); err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	equalLines(t, api.summary(), []string{"_imaps._tcp.example.com. SRV mail.example.org."})
}

func TestManagedRecordsAreProtected(t *testing.T) {
	seed := func(api *fakeAPI) {
		api.seed(map[string]any{"name": "www.example.com.", "type": "A", "data": "192.0.2.1", "auto": true})
		api.seed(map[string]any{"name": "www.example.com.", "type": "TXT", "data": "mine"})
	}
	ctx := context.Background()

	t.Run("wildcard delete skips them", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		seed(api)
		deleted, err := provider.DeleteRecords(ctx, testZone, []libdns.Record{libdns.RR{Name: "www"}})
		if err != nil {
			t.Fatalf("DeleteRecords: %v", err)
		}
		if len(deleted) != 1 {
			t.Errorf("expected 1 deleted record, got %d", len(deleted))
		}
		equalLines(t, api.summary(), []string{"www.example.com. A 192.0.2.1"})
	})

	t.Run("exact delete removes them", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		seed(api)
		if _, err := provider.DeleteRecords(ctx, testZone, []libdns.Record{
			libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.1")},
		}); err != nil {
			t.Fatalf("DeleteRecords: %v", err)
		}
		equalLines(t, api.summary(), []string{"www.example.com. TXT mine"})
	})

	t.Run("SetRecords refuses to replace them", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		seed(api)
		if _, err := provider.SetRecords(ctx, testZone, []libdns.Record{
			libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.9")},
		}); err == nil {
			t.Fatal("expected an error")
		}
		if len(api.calls) != 0 {
			t.Fatalf("expected no write, got %v", api.calls)
		}
	})

	t.Run("SetRecords accepts them when they already match", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		seed(api)
		if _, err := provider.SetRecords(ctx, testZone, []libdns.Record{
			libdns.Address{Name: "www", IP: netip.MustParseAddr("192.0.2.1"), TTL: time.Minute},
		}); err != nil {
			t.Fatalf("SetRecords: %v", err)
		}
		if len(api.calls) != 0 {
			t.Fatalf("expected no write, got %v", api.calls)
		}
	})
}

func TestSetRecordsChangesAPriorityInPlace(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "example.com.", "type": "MX", "data": "a.example.org.", "priority": 10})
	api.seed(map[string]any{"name": "example.com.", "type": "MX", "data": "c.example.org.", "priority": 10})

	// The input lists the targets in the opposite order. Each stale record
	// must be rewritten to the wanted record of the same target.
	if _, err := provider.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.MX{Name: "@", Preference: 20, Target: "c.example.org."},
		libdns.MX{Name: "@", Preference: 20, Target: "a.example.org."},
	}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	equalLines(t, api.summary(), []string{"example.com. MX a.example.org.", "example.com. MX c.example.org."})
	for _, record := range api.records {
		if record["priority"] != 20 {
			t.Errorf("%v: expected priority 20, got %v", record["data"], record["priority"])
		}
	}
	if api.calls[http.MethodPatch] != 2 || len(api.calls) != 1 {
		t.Errorf("expected exactly two PATCH requests, got %v", api.calls)
	}
}

func TestSetRecordsRejectsValuesTheAPICannotHoldTogether(t *testing.T) {
	api, provider := newFakeAPI(t)

	if _, err := provider.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.MX{Name: "@", Preference: 10, Target: "mail.example.org."},
		libdns.MX{Name: "@", Preference: 20, Target: "mail.example.org."},
	}); err == nil {
		t.Fatal("expected an error")
	}
	if len(api.calls) != 0 {
		t.Fatalf("expected no write, got %v", api.calls)
	}
}

func TestCancelledContext(t *testing.T) {
	api, provider := newFakeAPI(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := provider.AppendRecords(ctx, testZone, []libdns.Record{libdns.TXT{Name: "www", Text: "x"}}); err == nil {
		t.Fatal("expected an error for a cancelled context")
	}
	if len(api.calls) != 0 {
		t.Fatalf("expected no write, got %v", api.calls)
	}
}

func TestMarshalJSONUsesTheDocumentedKey(t *testing.T) {
	encoded, err := json.Marshal(&Provider{APIToken: "secret"})
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	if string(encoded) != `{"api_token":"secret"}` {
		t.Fatalf("unexpected encoding %s", encoded)
	}
}

func init() {
	// Keep the retry pauses out of the test run time.
	retryDelays = []time.Duration{time.Millisecond, time.Millisecond}
}

// TestCAAWithOneValueAndTwoTags covers the usual pair "issue" and "issuewild"
// for one CA. The API holds both, so SetRecords must not refuse them.
func TestCAAWithOneValueAndTwoTags(t *testing.T) {
	api, provider := newFakeAPI(t)
	if _, err := provider.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.CAA{Name: "@", Tag: "issue", Value: "letsencrypt.org"},
		libdns.CAA{Name: "@", Tag: "issuewild", Value: "letsencrypt.org"},
	}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if len(api.records) != 2 {
		t.Fatalf("expected two CAA records, got %v", api.records)
	}
}

// TestSRVWithOneTargetAndTwoPorts covers two services on one host.
func TestSRVWithOneTargetAndTwoPorts(t *testing.T) {
	api, provider := newFakeAPI(t)
	if _, err := provider.SetRecords(context.Background(), testZone, []libdns.Record{
		libdns.SRV{Service: "sip", Transport: "tcp", Name: "@", Priority: 10, Weight: 5, Port: 5060, Target: "sip.example.com."},
		libdns.SRV{Service: "sip", Transport: "tcp", Name: "@", Priority: 10, Weight: 5, Port: 5061, Target: "sip.example.com."},
	}); err != nil {
		t.Fatalf("SetRecords: %v", err)
	}
	if len(api.records) != 2 {
		t.Fatalf("expected two SRV records, got %v", api.records)
	}
}

// TestAppendedRecordsCarryTheirID: the ID lets a key without read access
// delete exactly the record it created.
func TestAppendedRecordsCarryTheirID(t *testing.T) {
	_, provider := newFakeAPI(t)
	created, err := provider.AppendRecords(context.Background(), testZone, []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token"},
	})
	if err != nil {
		t.Fatalf("AppendRecords: %v", err)
	}
	id, ok := recordIDOf(created[0])
	if !ok || id <= 0 {
		t.Fatalf("expected a RecordID in ProviderData, got %#v", created[0])
	}
}

// TestIncompleteCreateAnswerIsAnError reproduces the path certmagic takes: the
// record AppendRecords returns goes to DeleteRecords on cleanup. An answer
// without the record used to come back as a record with an empty type and
// value, and the cleanup then deleted every record at the zone apex.
func TestIncompleteCreateAnswerIsAnError(t *testing.T) {
	answers := map[string]string{
		"no response member": `{"success":true}`,
		"empty record":       `{"success":true,"code":0,"response":{}}`,
		"record without id":  `{"success":true,"code":0,"response":{"name":"_acme-challenge.example.com.","type":"TXT","data":"token"}}`,
		"another name":       `{"success":true,"code":0,"response":{"id":7,"name":"example.com.","type":"TXT","data":"token"}}`,
		"another type":       `{"success":true,"code":0,"response":{"id":7,"name":"_acme-challenge.example.com.","type":"A","data":"token"}}`,
		"no value":           `{"success":true,"code":0,"response":{"id":7,"name":"_acme-challenge.example.com.","type":"TXT","data":""}}`,
	}
	for name, answer := range answers {
		answer := answer
		t.Run(name, func(t *testing.T) {
			api, provider := newFakeAPI(t)
			api.seed(map[string]any{"name": "example.com.", "type": "A", "data": "192.0.2.1"})
			api.seed(map[string]any{"name": "example.com.", "type": "MX", "data": "mail.example.com.", "priority": 10})
			api.intercept = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method != http.MethodPost {
					return false
				}
				w.Header().Set("Content-Type", "application/json")
				_, _ = w.Write([]byte(answer))
				return true
			}

			created, err := provider.AppendRecords(context.Background(), testZone, []libdns.Record{
				libdns.TXT{Name: "_acme-challenge", Text: "token"},
			})
			if err == nil {
				t.Fatalf("expected an error, got records %#v", created)
			}
			if len(created) != 0 {
				t.Fatalf("expected no records, got %#v", created)
			}
			// Even a caller that ignores the error cannot widen a delete.
			if _, err := provider.DeleteRecords(context.Background(), testZone, created); err != nil {
				t.Fatalf("DeleteRecords: %v", err)
			}
			equalLines(t, api.summary(), []string{"example.com. A 192.0.2.1", "example.com. MX mail.example.com."})
		})
	}
}

// denyReads answers every read like the API does for a key without dns:read.
func denyReads(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	writeEnvelope(w, http.StatusForbidden, nil, "API key lacks permission 'dns:read' for operation 'GetRecordsByDomain'")
	return true
}

// TestDeleteWithoutReadAccess covers a key that holds dns:write alone. The
// ACME cleanup passes back the record AppendRecords returned, which carries
// its ID, so it works without listing the zone.
func TestDeleteWithoutReadAccess(t *testing.T) {
	ctx := context.Background()

	t.Run("record from AppendRecords is deleted by its ID", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		api.seed(map[string]any{"name": "example.com.", "type": "A", "data": "192.0.2.1"})
		api.intercept = denyReads
		created, err := provider.AppendRecords(ctx, testZone, []libdns.Record{
			libdns.TXT{Name: "_acme-challenge", Text: "token"},
		})
		if err != nil {
			t.Fatalf("AppendRecords: %v", err)
		}
		deleted, err := provider.DeleteRecords(ctx, testZone, created)
		if err != nil {
			t.Fatalf("DeleteRecords: %v", err)
		}
		if len(deleted) != 1 {
			t.Fatalf("expected one deleted record, got %#v", deleted)
		}
		equalLines(t, api.summary(), []string{"example.com. A 192.0.2.1"})
	})

	t.Run("record without ID fails and deletes nothing", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		api.seed(map[string]any{"name": "_acme-challenge.example.com.", "type": "TXT", "data": "token"})
		api.intercept = denyReads
		_, err := provider.DeleteRecords(ctx, testZone, []libdns.Record{libdns.TXT{Name: "_acme-challenge", Text: "token"}})
		if err == nil || !strings.Contains(err.Error(), "dns:read") {
			t.Fatalf("expected the denied read as error, got %v", err)
		}
		if api.calls[http.MethodDelete] != 0 {
			t.Fatalf("expected no DELETE, got %v", api.calls)
		}
	})

	t.Run("wildcard with ID fails and deletes nothing", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		api.intercept = denyReads
		_, err := provider.DeleteRecords(ctx, testZone, []libdns.Record{libdns.TXT{Name: "_acme-challenge", ProviderData: RecordID(5)}})
		if err == nil {
			t.Fatal("expected an error")
		}
		if api.calls[http.MethodDelete] != 0 {
			t.Fatalf("expected no DELETE, got %v", api.calls)
		}
	})

	t.Run("one unmatchable record stops the whole call", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		api.intercept = denyReads
		_, err := provider.DeleteRecords(ctx, testZone, []libdns.Record{
			libdns.TXT{Name: "_acme-challenge", Text: "a", ProviderData: RecordID(5)},
			libdns.TXT{Name: "_acme-challenge", Text: "b"},
		})
		if err == nil {
			t.Fatal("expected an error")
		}
		if api.calls[http.MethodDelete] != 0 {
			t.Fatalf("expected no DELETE, got %v", api.calls)
		}
	})
}

// TestIDIsIgnoredWhenTheZoneCanBeRead: with read access the record is matched
// by name, type and value; a stale or foreign ID changes nothing.
func TestIDIsIgnoredWhenTheZoneCanBeRead(t *testing.T) {
	api, provider := newFakeAPI(t)
	api.seed(map[string]any{"name": "www.example.com.", "type": "A", "data": "192.0.2.1"})
	api.seed(map[string]any{"name": "_acme-challenge.example.com.", "type": "TXT", "data": "token"})
	firstID := RecordID(api.records[0]["id"].(int))

	if _, err := provider.DeleteRecords(context.Background(), testZone, []libdns.Record{
		libdns.TXT{Name: "_acme-challenge", Text: "token", ProviderData: firstID},
	}); err != nil {
		t.Fatalf("DeleteRecords: %v", err)
	}
	equalLines(t, api.summary(), []string{"www.example.com. A 192.0.2.1"})
}

// TestTransientFailuresAreRetried covers reads and deletes, which are safe to
// repeat.
func TestTransientFailuresAreRetried(t *testing.T) {
	for _, status := range []int{http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		status := status
		t.Run(http.StatusText(status), func(t *testing.T) {
			api, provider := newFakeAPI(t)
			api.seed(map[string]any{"name": "www.example.com.", "type": "TXT", "data": "x"})
			failures := map[string]int{}
			api.intercept = func(w http.ResponseWriter, r *http.Request) bool {
				if r.Method == http.MethodPost || failures[r.Method] >= 1 {
					return false
				}
				failures[r.Method]++
				writeEnvelope(w, status, nil, "temporary failure")
				return true
			}
			if _, err := provider.DeleteRecords(context.Background(), testZone, []libdns.Record{libdns.TXT{Name: "www", Text: "x"}}); err != nil {
				t.Fatalf("DeleteRecords: %v", err)
			}
			if failures[http.MethodGet] != 1 || failures[http.MethodDelete] != 1 {
				t.Fatalf("expected one failed GET and DELETE, got %v", failures)
			}
			equalLines(t, api.summary(), nil)
		})
	}
}

// TestPermanentFailuresAreNotRetried: a Domain-Guardian block (HTTP 500 on the
// record endpoints) and a create are never repeated.
func TestPermanentFailuresAreNotRetried(t *testing.T) {
	t.Run("domain guardian", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		api.seed(map[string]any{"name": "www.example.com.", "type": "TXT", "data": "x"})
		deletes := 0
		api.intercept = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodDelete {
				return false
			}
			deletes++
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"success":false,"code":1,"error":"Blocked by Domain Guardian: this action requires an interactive 2FA confirmation."}`))
			return true
		}
		_, err := provider.DeleteRecords(context.Background(), testZone, []libdns.Record{libdns.TXT{Name: "www", Text: "x"}})
		if err == nil {
			t.Fatal("expected an error")
		}
		if deletes != 1 {
			t.Fatalf("expected one DELETE, got %d", deletes)
		}
	})

	t.Run("create", func(t *testing.T) {
		api, provider := newFakeAPI(t)
		posts := 0
		api.intercept = func(w http.ResponseWriter, r *http.Request) bool {
			if r.Method != http.MethodPost {
				return false
			}
			posts++
			writeEnvelope(w, http.StatusBadGateway, nil, "bad gateway")
			return true
		}
		if _, err := provider.AppendRecords(context.Background(), testZone, []libdns.Record{libdns.TXT{Name: "www", Text: "x"}}); err == nil {
			t.Fatal("expected an error")
		}
		if posts != 1 {
			t.Fatalf("expected one POST, got %d", posts)
		}
	})
}

// TestWaitingCallerHonoursItsContext: a call that waits for another one gives
// up when its own context ends instead of waiting for the other to finish.
func TestWaitingCallerHonoursItsContext(t *testing.T) {
	api, provider := newFakeAPI(t)
	release := make(chan struct{})
	entered := make(chan struct{})
	var once sync.Once
	api.intercept = func(w http.ResponseWriter, r *http.Request) bool {
		if r.Method != http.MethodGet {
			return false
		}
		once.Do(func() { close(entered) })
		<-release
		return false
	}
	defer close(release)

	go func() { _, _ = provider.GetRecords(context.Background(), testZone) }()
	<-entered

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	started := time.Now()
	_, err := provider.GetRecords(ctx, testZone)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected the deadline as error, got %v", err)
	}
	if waited := time.Since(started); waited > time.Second {
		t.Fatalf("the waiting caller blocked for %v", waited)
	}
}
