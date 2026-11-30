// Package regfish implements a DNS record management client compatible
// with the libdns interfaces for regfish.
package regfish

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/libdns/libdns"
	rfns "github.com/regfish/regfish-dnsapi-go"
)

// userAgent identifies this provider to the regfish API.
const userAgent = "libdns-regfish"

// Provider facilitates DNS record manipulation with regfish.
type Provider struct {
	// APIToken is a regfish API key (regfish dash: Account, Security, API keys).
	APIToken string `json:"api_token,omitempty"`

	// baseURL overrides the API endpoint. It is only set by tests.
	baseURL string

	client *rfns.Client
	once   sync.Once
	mutex  sync.Mutex
}

// apiClient returns the lazily created API client.
func (p *Provider) apiClient() *rfns.Client {
	p.once.Do(func() {
		options := []rfns.Option{rfns.WithUserAgent(userAgent)}
		if p.baseURL != "" {
			options = append(options, rfns.WithBaseURL(p.baseURL))
		}
		p.client = rfns.NewClient(p.APIToken, options...)
	})
	return p.client
}

// lock serializes the calls of one Provider. A caller whose context ended
// while it was waiting does not start its work.
func (p *Provider) lock(ctx context.Context) (unlock func(), err error) {
	p.mutex.Lock()
	if err := ctx.Err(); err != nil {
		p.mutex.Unlock()
		return nil, err
	}
	return p.mutex.Unlock, nil
}

// listZone returns the records the API stores within the zone.
//
// The API resolves the name it is given to the zone that contains it, so asking
// for "sub.example.com" returns all of "example.com". Records outside of the
// requested zone are dropped here, which keeps every later comparison and
// deletion inside the zone the caller named.
func (p *Provider) listZone(ctx context.Context, zone string) ([]rfns.Record, error) {
	records, err := p.apiClient().ListRecordsByDomain(ctx, strings.TrimSuffix(zoneFQDN(zone), "."))
	if err != nil {
		return nil, fmt.Errorf("failed to get records for zone %s: %w", zone, err)
	}

	inside := records[:0]
	for _, rec := range records {
		if inZone(canonicalName(rec.Name, zone), zone) {
			inside = append(inside, rec)
		}
	}
	return inside, nil
}

// GetRecords lists all the records in the zone.
func (p *Provider) GetRecords(ctx context.Context, zone string) ([]libdns.Record, error) {
	unlock, err := p.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	existing, err := p.listZone(ctx, zone)
	if err != nil {
		return nil, err
	}

	records := make([]libdns.Record, 0, len(existing))
	for _, rec := range existing {
		records = append(records, fromAPIRecord(rec, zone))
	}
	return records, nil
}

// AppendRecords adds records to the zone. It returns the records that were added.
func (p *Provider) AppendRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	unlock, err := p.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Validate the whole input before the first write.
	wanted := make([]rfns.Record, 0, len(records))
	for _, record := range records {
		rec, err := toAPIRecord(record, zone)
		if err != nil {
			return nil, err
		}
		wanted = append(wanted, rec)
	}

	created := make([]libdns.Record, 0, len(wanted))
	for _, rec := range wanted {
		added, err := p.apiClient().AddRecord(ctx, rec)
		if err != nil {
			return created, fmt.Errorf("failed to create record %s: %w", rec.Name, err)
		}
		created = append(created, fromAPIRecord(added, zone))
	}
	return created, nil
}

// rrsetChange is what SetRecords has to do to one RRset.
type rrsetChange struct {
	// kept are records that already hold a wanted value; retime lists those of
	// them whose TTL has to follow the input, keyed by record ID.
	kept   []rfns.Record
	retime map[int]rfns.Record
	// stale are records of the RRset that are not part of the input.
	stale []rfns.Record
	// missing are wanted records the zone does not hold yet.
	missing []rfns.Record
}

// SetRecords makes the input records the only members of their RRsets: for
// every (name, type) pair in the input, records of that pair which are not part
// of the input are removed, and missing ones are created. Records of other
// names or types are left alone. It returns the records that were set.
//
// The input is checked completely before the first write. SetRecords refuses
// to work on an RRset that contains a record managed by regfish itself (one
// the API reports as "auto") unless that record already has a wanted value.
//
// The API has no transaction, so the change is applied record by record. A
// record that only needs a different value is updated in place rather than
// deleted and re-created, which keeps a single-record RRset resolvable
// throughout. If a request fails midway, the records set so far are returned
// together with the error.
func (p *Provider) SetRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	unlock, err := p.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Group the input by RRset, keeping the order in which RRsets first appear.
	type rrsetKey struct{ name, recordType string }
	var order []rrsetKey
	wantedBySet := make(map[rrsetKey][]rfns.Record)
	for _, record := range records {
		wanted, err := toAPIRecord(record, zone)
		if err != nil {
			return nil, err
		}
		if wanted.Type == "" {
			return nil, fmt.Errorf("record %s has no type", wanted.Name)
		}
		key := rrsetKey{canonicalName(wanted.Name, zone), wanted.Type}
		if _, known := wantedBySet[key]; !known {
			order = append(order, key)
		}

		duplicate := false
		for _, other := range wantedBySet[key] {
			if sameData(other, wanted) {
				// A value given twice for the same RRset is one record.
				duplicate = true
				break
			}
			if sameTarget(other, wanted) {
				// For example two MX records with one target and different
				// priorities. The API identifies a record by name, type and
				// data, so it cannot hold both.
				return nil, fmt.Errorf("records %s %s share the value %q and differ only in priority or other parameters; regfish cannot store both", wanted.Name, wanted.Type, wanted.Data)
			}
		}
		if !duplicate {
			wantedBySet[key] = append(wantedBySet[key], wanted)
		}
	}

	existing, err := p.listZone(ctx, zone)
	if err != nil {
		return nil, err
	}

	// Plan every RRset before changing anything.
	changes := make([]rrsetChange, 0, len(order))
	for _, key := range order {
		change := rrsetChange{
			retime:  make(map[int]rfns.Record),
			missing: append([]rfns.Record(nil), wantedBySet[key]...),
		}
		for _, current := range existing {
			if canonicalName(current.Name, zone) != key.name || strings.ToUpper(current.Type) != key.recordType {
				continue
			}
			matched := -1
			for i, wanted := range change.missing {
				if sameData(current, wanted) {
					matched = i
					break
				}
			}
			if matched < 0 {
				if current.Auto {
					return nil, fmt.Errorf("record %s %s is managed by regfish and is not part of the input; refusing to replace it", current.Name, current.Type)
				}
				change.stale = append(change.stale, current)
				continue
			}

			wanted := change.missing[matched]
			change.missing = append(change.missing[:matched], change.missing[matched+1:]...)
			change.kept = append(change.kept, current)
			if wanted.TTL != 0 && wanted.TTL != current.TTL && !current.Auto {
				change.retime[current.ID] = wanted
			}
		}
		changes = append(changes, change)
	}

	var result []libdns.Record
	for _, change := range changes {
		for _, current := range change.kept {
			if wanted, ok := change.retime[current.ID]; ok {
				updated, err := p.apiClient().PatchRecordByRRID(ctx, current.ID, wanted)
				if err != nil {
					return result, fmt.Errorf("failed to update record %s: %w", wanted.Name, err)
				}
				current = updated
			}
			result = append(result, fromAPIRecord(current, zone))
		}

		// Turn stale records into missing ones in place while both remain. A
		// stale record is paired with the wanted record of the same data value
		// first (say, an MX whose priority changes): the API holds only one
		// record per name, type and data, so rewriting any other record to
		// that value would collide with it.
		stale, missing := pairByTarget(change.stale, change.missing)
		for len(stale) > 0 && len(missing) > 0 {
			updated, err := p.apiClient().PatchRecordByRRID(ctx, stale[0].ID, missing[0])
			if err != nil {
				return result, fmt.Errorf("failed to update record %s: %w", missing[0].Name, err)
			}
			result = append(result, fromAPIRecord(updated, zone))
			stale, missing = stale[1:], missing[1:]
		}
		for _, wanted := range missing {
			created, err := p.apiClient().AddRecord(ctx, wanted)
			if err != nil {
				return result, fmt.Errorf("failed to create record %s: %w", wanted.Name, err)
			}
			result = append(result, fromAPIRecord(created, zone))
		}
		for _, surplus := range stale {
			if err := p.apiClient().DeleteRecordByRRID(ctx, surplus.ID); err != nil && !rfns.IsNotFound(err) {
				return result, fmt.Errorf("failed to delete record ID %d: %w", surplus.ID, err)
			}
		}
	}

	return result, nil
}

// pairByTarget reorders stale and missing records so that records sharing a
// data value sit at the same index, ahead of the unpaired rest.
func pairByTarget(stale, missing []rfns.Record) (pairedStale, pairedMissing []rfns.Record) {
	restMissing := append([]rfns.Record(nil), missing...)
	var restStale []rfns.Record
	for _, old := range stale {
		matched := -1
		for i, wanted := range restMissing {
			if sameTarget(old, wanted) {
				matched = i
				break
			}
		}
		if matched < 0 {
			restStale = append(restStale, old)
			continue
		}
		pairedStale = append(pairedStale, old)
		pairedMissing = append(pairedMissing, restMissing[matched])
		restMissing = append(restMissing[:matched], restMissing[matched+1:]...)
	}

	// The unpaired records follow, padded so that the indexes stay aligned
	// for as long as both lists have entries.
	for len(restStale) > 0 && len(restMissing) > 0 {
		pairedStale = append(pairedStale, restStale[0])
		pairedMissing = append(pairedMissing, restMissing[0])
		restStale, restMissing = restStale[1:], restMissing[1:]
	}
	return append(pairedStale, restStale...), append(pairedMissing, restMissing...)
}

// DeleteRecords deletes the records from the zone that match the input. Type,
// TTL and value act as wildcards when left empty; the name must always be
// given. Input records that do not exist in the zone are ignored. It returns
// the records that were deleted.
//
// A record managed by regfish itself (one the API reports as "auto") is only
// deleted when the input names its type and value. A wildcard never removes it.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	unlock, err := p.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Validate the whole input before the first write. This also rejects a
	// record without a name, which would otherwise match the entire apex.
	type deletion struct {
		rr     libdns.RR
		wanted rfns.Record
	}
	deletions := make([]deletion, 0, len(records))
	for _, record := range records {
		wanted, err := toAPIRecord(record, zone)
		if err != nil {
			return nil, err
		}
		deletions = append(deletions, deletion{record.RR(), wanted})
	}

	existing, err := p.listZone(ctx, zone)
	if err != nil {
		return nil, err
	}

	var deleted []libdns.Record
	removed := make(map[int]bool)

	for _, del := range deletions {
		name := canonicalName(del.wanted.Name, zone)
		exact := del.rr.Type != "" && del.rr.Data != ""

		for _, current := range existing {
			if removed[current.ID] || canonicalName(current.Name, zone) != name {
				continue
			}
			if del.rr.Type != "" && !strings.EqualFold(current.Type, del.rr.Type) {
				continue
			}
			if del.rr.TTL != 0 && time.Duration(current.TTL)*time.Second != del.rr.TTL {
				continue
			}
			if del.rr.Data != "" && !sameData(current, del.wanted) {
				continue
			}
			if current.Auto && !exact {
				continue
			}

			if err := p.apiClient().DeleteRecordByRRID(ctx, current.ID); err != nil {
				if rfns.IsNotFound(err) {
					// Gone already, which is the state the caller asked for.
					removed[current.ID] = true
					continue
				}
				return deleted, fmt.Errorf("failed to delete record ID %d: %w", current.ID, err)
			}
			removed[current.ID] = true
			deleted = append(deleted, fromAPIRecord(current, zone))
		}
	}

	return deleted, nil
}

// Interface guards
var (
	_ libdns.RecordGetter   = (*Provider)(nil)
	_ libdns.RecordAppender = (*Provider)(nil)
	_ libdns.RecordSetter   = (*Provider)(nil)
	_ libdns.RecordDeleter  = (*Provider)(nil)
)
