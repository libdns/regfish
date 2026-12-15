// Package regfish implements a DNS record management client compatible
// with the libdns interfaces for regfish.
package regfish

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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

	// slot serializes the calls of one Provider. It is a channel rather than
	// a mutex so that a caller can stop waiting when its context ends.
	slot     chan struct{}
	slotOnce sync.Once
}

// RecordID is the regfish ID of a record. Records this provider returns carry
// it in their ProviderData field; generic libdns.RR values (ALIAS, TLSA and
// read-only types) have no such field and carry none.
//
// DeleteRecords uses the ID only when the API key may not read the zone, as
// with a key that holds "dns:write" alone. It then deletes a record that
// carries an ID by that ID. A key that can read the zone always matches by
// name, type and value, so an ID never changes what such a delete removes.
type RecordID int

// retryDelays are the pauses before the second and third attempt of a request
// that is safe to repeat. libdns asks providers to absorb transient failures
// without adding much latency.
var retryDelays = []time.Duration{250 * time.Millisecond, time.Second}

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

// lock serializes the calls of one Provider. A caller gives up waiting when
// its context ends, and one whose context ended meanwhile does not start.
func (p *Provider) lock(ctx context.Context) (unlock func(), err error) {
	p.slotOnce.Do(func() { p.slot = make(chan struct{}, 1) })
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	select {
	case p.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	if err := ctx.Err(); err != nil {
		<-p.slot
		return nil, err
	}
	return func() { <-p.slot }, nil
}

// retryable reports whether err is a transient failure: a transport error,
// HTTP 429, or a 5xx other than the Domain-Guardian block, which the record
// endpoints also answer with HTTP 500 and which no retry can clear.
func retryable(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return false
	}
	if rfns.IsDomainGuardianBlocked(err) {
		return false
	}
	status := rfns.StatusCode(err)
	switch {
	case status == http.StatusTooManyRequests || status >= 500:
		return true
	case status != 0:
		return false
	default:
		// No API answer at all, for example a reset connection.
		return true
	}
}

// retry runs a request that is safe to repeat (a read or a delete by ID) and
// repeats it after a transient failure, at most len(retryDelays) times.
func retry(ctx context.Context, request func() error) error {
	err := request()
	for _, delay := range retryDelays {
		if !retryable(err) {
			return err
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return err
		case <-timer.C:
		}
		err = request()
	}
	return err
}

// confirmWritten checks the record the API returned for a create or update
// before it is handed on. A caller may pass it straight back to DeleteRecords,
// as certmagic does when it removes an ACME challenge, and there an empty type
// or value matches every record of the name. An answer without an ID, with
// another name or type, or without the value that was sent is an error.
func confirmWritten(sent, got rfns.Record, zone string) error {
	switch {
	case got.ID <= 0:
		return errors.New("the API reported success but returned no record ID")
	case canonicalName(got.Name, zone) != canonicalName(sent.Name, zone):
		return fmt.Errorf("the API returned a record named %q", got.Name)
	case !strings.EqualFold(got.Type, sent.Type):
		return fmt.Errorf("the API returned a record of type %q", got.Type)
	case sent.Data != "" && got.Data == "":
		return errors.New("the API returned the record without its value")
	}
	return nil
}

// addRecord creates a record and confirms the answer.
func (p *Provider) addRecord(ctx context.Context, rec rfns.Record, zone string) (rfns.Record, error) {
	added, err := p.apiClient().AddRecord(ctx, rec)
	if err != nil {
		return rfns.Record{}, fmt.Errorf("failed to create record %s: %w", rec.Name, err)
	}
	if err := confirmWritten(rec, added, zone); err != nil {
		return rfns.Record{}, fmt.Errorf("creating record %s %s: %w", rec.Name, rec.Type, err)
	}
	return added, nil
}

// patchRecord updates the record with the given ID and confirms the answer.
func (p *Provider) patchRecord(ctx context.Context, id int, rec rfns.Record, zone string) (rfns.Record, error) {
	updated, err := p.apiClient().PatchRecordByRRID(ctx, id, rec)
	if err != nil {
		return rfns.Record{}, fmt.Errorf("failed to update record %s: %w", rec.Name, err)
	}
	if err := confirmWritten(rec, updated, zone); err != nil {
		return rfns.Record{}, fmt.Errorf("updating record %s %s: %w", rec.Name, rec.Type, err)
	}
	return updated, nil
}

// deleteRecord deletes the record with the given ID. A record that is gone
// already counts as deleted: that is the state the caller asked for.
func (p *Provider) deleteRecord(ctx context.Context, id int) (gone bool, err error) {
	err = retry(ctx, func() error { return p.apiClient().DeleteRecordByRRID(ctx, id) })
	switch {
	case err == nil:
		return true, nil
	case rfns.IsNotFound(err):
		return false, nil
	default:
		return false, fmt.Errorf("failed to delete record ID %d: %w", id, err)
	}
}

// listZone returns the records the API stores within the zone.
//
// The API resolves the name it is given to the zone that contains it, so asking
// for "sub.example.com" returns all of "example.com". Records outside of the
// requested zone are dropped here, which keeps every later comparison and
// deletion inside the zone the caller named.
func (p *Provider) listZone(ctx context.Context, zone string) ([]rfns.Record, error) {
	var records []rfns.Record
	err := retry(ctx, func() (err error) {
		records, err = p.apiClient().ListRecordsByDomain(ctx, strings.TrimSuffix(zoneFQDN(zone), "."))
		return err
	})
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

	// A create is not repeated after a failure: if the first attempt reached
	// the API, the second would fail as a duplicate of the record it made.
	created := make([]libdns.Record, 0, len(wanted))
	for _, rec := range wanted {
		added, err := p.addRecord(ctx, rec, zone)
		if err != nil {
			return created, err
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
			if sameIdentity(other, wanted) {
				// Two MX records with one target and different priorities.
				// The API keys an MX on its target alone, so it cannot hold
				// both.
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
				updated, err := p.patchRecord(ctx, current.ID, wanted, zone)
				if err != nil {
					return result, err
				}
				current = updated
			}
			result = append(result, fromAPIRecord(current, zone))
		}

		// Turn stale records into missing ones in place while both remain. A
		// stale record is paired with the wanted record the API would take
		// for the same record first (an MX whose priority changes): rewriting
		// any other record to that target would collide with it.
		stale, missing := pairByIdentity(change.stale, change.missing)
		for len(stale) > 0 && len(missing) > 0 {
			updated, err := p.patchRecord(ctx, stale[0].ID, missing[0], zone)
			if err != nil {
				return result, err
			}
			result = append(result, fromAPIRecord(updated, zone))
			stale, missing = stale[1:], missing[1:]
		}
		for _, wanted := range missing {
			created, err := p.addRecord(ctx, wanted, zone)
			if err != nil {
				return result, err
			}
			result = append(result, fromAPIRecord(created, zone))
		}
		for _, surplus := range stale {
			if _, err := p.deleteRecord(ctx, surplus.ID); err != nil {
				return result, err
			}
		}
	}

	return result, nil
}

// pairByIdentity reorders stale and missing records so that records the API
// would take for the same record sit at the same index, ahead of the unpaired
// rest.
func pairByIdentity(stale, missing []rfns.Record) (pairedStale, pairedMissing []rfns.Record) {
	restMissing := append([]rfns.Record(nil), missing...)
	var restStale []rfns.Record
	for _, old := range stale {
		matched := -1
		for i, wanted := range restMissing {
			if sameIdentity(old, wanted) {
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
//
// Matching needs the right to read the zone. Without it, input records that
// name their type and value and carry the RecordID this provider attached are
// deleted by that ID; see deleteByID.
func (p *Provider) DeleteRecords(ctx context.Context, zone string, records []libdns.Record) ([]libdns.Record, error) {
	unlock, err := p.lock(ctx)
	if err != nil {
		return nil, err
	}
	defer unlock()

	// Validate the whole input before the first write. This also rejects a
	// record without a name, which would otherwise match the entire apex.
	deletions := make([]deletion, 0, len(records))
	for _, record := range records {
		wanted, err := toAPIRecord(record, zone)
		if err != nil {
			return nil, err
		}
		deletions = append(deletions, deletion{record, record.RR(), wanted})
	}

	existing, err := p.listZone(ctx, zone)
	if err != nil {
		if rfns.IsPermissionDenied(err) {
			return p.deleteByID(ctx, deletions, err)
		}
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

			gone, err := p.deleteRecord(ctx, current.ID)
			if err != nil {
				return deleted, err
			}
			removed[current.ID] = true
			if gone {
				deleted = append(deleted, fromAPIRecord(current, zone))
			}
		}
	}

	return deleted, nil
}

// deletion is one input record of DeleteRecords, validated.
type deletion struct {
	record libdns.Record
	rr     libdns.RR
	wanted rfns.Record
}

// deleteByID is the path DeleteRecords takes when the API key may not read the
// zone: a key with "dns:write" alone, or a credential bound to ACME
// challenges. Every input record must name its type and value and carry the
// RecordID this provider attached when it created or listed it. Anything else
// cannot be matched without reading the zone, so the call then fails with the
// error of the denied read and deletes nothing.
//
// This is what lets Caddy and other ACME clients remove a challenge record
// with a key that cannot read the zone: they pass back the record that
// AppendRecords returned.
func (p *Provider) deleteByID(ctx context.Context, deletions []deletion, readErr error) ([]libdns.Record, error) {
	ids := make([]RecordID, 0, len(deletions))
	for _, del := range deletions {
		id, ok := recordIDOf(del.record)
		if !ok || del.rr.Type == "" || del.rr.Data == "" {
			return nil, fmt.Errorf("record %s %s can only be deleted by matching the zone, which this API key may not read: %w", del.rr.Name, del.rr.Type, readErr)
		}
		ids = append(ids, id)
	}

	var deleted []libdns.Record
	for i, id := range ids {
		gone, err := p.deleteRecord(ctx, int(id))
		if err != nil {
			return deleted, err
		}
		if gone {
			deleted = append(deleted, deletions[i].record)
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
