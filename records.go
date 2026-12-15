package regfish

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/libdns/libdns"
	rfns "github.com/regfish/regfish-dnsapi-go"
)

// The regfish API keeps the type-specific values of a record in fields of their
// own: an MX record is a target in "data" plus a "priority", not the text
// "10 mail.example.com.". The functions in this file translate between that
// shape and the libdns record types.

// zoneFQDN returns the zone in lower case with exactly one trailing dot.
func zoneFQDN(zone string) string {
	return strings.ToLower(strings.TrimSuffix(zone, ".")) + "."
}

// absoluteName makes a libdns record name fully qualified within the zone.
func absoluteName(name, zone string) string {
	return libdns.AbsoluteName(name, zoneFQDN(zone))
}

// canonicalName returns a comparable form of a record name: fully qualified,
// lower case, without the trailing dot. The API reports names fully qualified
// and may report the apex as "@".
func canonicalName(name, zone string) string {
	return strings.ToLower(strings.TrimSuffix(absoluteName(name, zone), "."))
}

// inZone reports whether a canonical name is the zone apex or lies below it.
// The comparison is by label, so "notexample.com" is not in "example.com".
func inZone(canonical, zone string) bool {
	apex := strings.TrimSuffix(zoneFQDN(zone), ".")
	return canonical == apex || strings.HasSuffix(canonical, "."+apex)
}

// relativeName returns the name of an API record relative to the zone, with
// "@" for the apex. Unlike libdns.RelativeName it ignores case.
func relativeName(name, zone string) string {
	canonical := canonicalName(name, zone)
	apex := strings.TrimSuffix(zoneFQDN(zone), ".")
	if canonical == apex {
		return "@"
	}
	if strings.HasSuffix(canonical, "."+apex) {
		return canonical[:len(canonical)-len(apex)-1]
	}
	return canonical
}

// fqdnTarget ensures a target host ends with a dot, as the API requires. A
// target without one is taken to be fully qualified already.
func fqdnTarget(target string) string {
	if target == "" || strings.HasSuffix(target, ".") {
		return target
	}
	return target + "."
}

func intPtr(v int) *int { return &v }

// toAPIRecord converts a libdns record into the shape the API expects. It
// rejects records without a name and names that lie outside the zone: the API
// finds the zone from the record name alone, so such a record would otherwise
// be written to a different zone of the same account.
func toAPIRecord(record libdns.Record, zone string) (rfns.Record, error) {
	// An SRV record at the apex may carry an empty name next to its service
	// and transport labels.
	if srv, ok := record.(libdns.SRV); ok && srv.Name == "" && (srv.Service != "" || srv.Transport != "") {
		srv.Name = "@"
		record = srv
	}

	// A generic RR carries its values as text. Parsing it into the specific
	// type lets it take the same path as a typed record.
	if generic, ok := record.(libdns.RR); ok {
		if parsed, err := generic.Parse(); err == nil {
			record = parsed
		}
	}

	rr := record.RR()
	if rr.Name == "" {
		return rfns.Record{}, fmt.Errorf("record of type %q has no name; use \"@\" for the zone apex", rr.Type)
	}
	if !inZone(canonicalName(rr.Name, zone), zone) {
		return rfns.Record{}, fmt.Errorf("record name %q is outside of zone %q", rr.Name, zone)
	}
	api := rfns.Record{
		Name: absoluteName(rr.Name, zone),
		Type: strings.ToUpper(rr.Type),
		Data: rr.Data,
		TTL:  int(rr.TTL / time.Second),
	}

	switch rec := record.(type) {
	case libdns.Address:
		api.Data = rec.IP.String()
	case libdns.TXT:
		api.Data = rec.Text
	case libdns.CNAME:
		api.Data = fqdnTarget(rec.Target)
	case libdns.NS:
		api.Data = fqdnTarget(rec.Target)
	case libdns.MX:
		api.Data = fqdnTarget(rec.Target)
		api.Priority = intPtr(int(rec.Preference))
	case libdns.SRV:
		api.Data = fqdnTarget(rec.Target)
		api.Priority = intPtr(int(rec.Priority))
		api.Weight = intPtr(int(rec.Weight))
		api.Port = intPtr(int(rec.Port))
	case libdns.CAA:
		tag := rec.Tag
		api.Data = rec.Value
		api.Flags = intPtr(int(rec.Flags))
		api.Tag = &tag
	default:
		switch api.Type {
		case "ALIAS":
			api.Data = fqdnTarget(rr.Data)
		case "TLSA":
			// "usage selector matching-type data"
			if fields := strings.Fields(rr.Data); len(fields) >= 4 {
				usage, errUsage := strconv.Atoi(fields[0])
				selector, errSelector := strconv.Atoi(fields[1])
				matchingType, errMatching := strconv.Atoi(fields[2])
				if errUsage == nil && errSelector == nil && errMatching == nil {
					api.Usage = &usage
					api.Selector = &selector
					api.MatchingType = &matchingType
					api.Data = strings.Join(fields[3:], "")
				}
			}
		}
	}

	return api, nil
}

// fromAPIRecord converts an API record into the matching libdns type. Types
// libdns has no struct for come back as a generic libdns.RR.
func fromAPIRecord(rec rfns.Record, zone string) libdns.Record {
	name := relativeName(rec.Name, zone)
	ttl := time.Duration(rec.TTL) * time.Second
	generic := libdns.RR{Name: name, TTL: ttl, Type: rec.Type, Data: rec.Data}
	var id any
	if rec.ID > 0 {
		id = RecordID(rec.ID)
	}

	switch strings.ToUpper(rec.Type) {
	case "A", "AAAA":
		ip, err := netip.ParseAddr(rec.Data)
		if err != nil {
			return generic
		}
		return libdns.Address{Name: name, TTL: ttl, IP: ip, ProviderData: id}
	case "TXT":
		return libdns.TXT{Name: name, TTL: ttl, Text: rec.Data, ProviderData: id}
	case "CNAME":
		return libdns.CNAME{Name: name, TTL: ttl, Target: rec.Data, ProviderData: id}
	case "NS":
		return libdns.NS{Name: name, TTL: ttl, Target: rec.Data, ProviderData: id}
	case "MX":
		if rec.Priority == nil || !fitsUint16(*rec.Priority) {
			return generic
		}
		return libdns.MX{Name: name, TTL: ttl, Preference: uint16(*rec.Priority), Target: rec.Data, ProviderData: id}
	case "SRV":
		if rec.Priority == nil || rec.Weight == nil || rec.Port == nil ||
			!fitsUint16(*rec.Priority) || !fitsUint16(*rec.Weight) || !fitsUint16(*rec.Port) {
			return generic
		}
		srv := libdns.SRV{
			TTL:      ttl,
			Priority: uint16(*rec.Priority),
			Weight:   uint16(*rec.Weight),
			Port:     uint16(*rec.Port),
			Target:   rec.Data,

			ProviderData: id,
		}
		// "_service._transport.name"; anything else keeps the name as it is.
		labels := strings.SplitN(name, ".", 3)
		if len(labels) >= 2 && strings.HasPrefix(labels[0], "_") && strings.HasPrefix(labels[1], "_") {
			srv.Service = strings.TrimPrefix(labels[0], "_")
			srv.Transport = strings.TrimPrefix(labels[1], "_")
			srv.Name = "@"
			if len(labels) == 3 {
				srv.Name = labels[2]
			}
		} else {
			srv.Name = name
		}
		return srv
	case "CAA":
		if rec.Flags == nil || rec.Tag == nil || *rec.Flags < 0 || *rec.Flags > 255 {
			return generic
		}
		return libdns.CAA{Name: name, TTL: ttl, Flags: uint8(*rec.Flags), Tag: *rec.Tag, Value: rec.Data, ProviderData: id}
	case "TLSA":
		if rec.Usage != nil && rec.Selector != nil && rec.MatchingType != nil {
			generic.Data = fmt.Sprintf("%d %d %d %s", *rec.Usage, *rec.Selector, *rec.MatchingType, rec.Data)
		}
		return generic
	default:
		return generic
	}
}

func fitsUint16(v int) bool { return v >= 0 && v <= 65535 }

// sameData reports whether two API records of the same name and type hold the
// same value. The TTL is not part of a record's value.
func sameData(a, b rfns.Record) bool {
	if !sameInt(a.Priority, b.Priority) || !sameInt(a.Weight, b.Weight) || !sameInt(a.Port, b.Port) ||
		!sameInt(a.Flags, b.Flags) || !sameInt(a.Usage, b.Usage) || !sameInt(a.Selector, b.Selector) ||
		!sameInt(a.MatchingType, b.MatchingType) {
		return false
	}
	if (a.Tag == nil) != (b.Tag == nil) || (a.Tag != nil && *a.Tag != *b.Tag) {
		return false
	}

	switch strings.ToUpper(a.Type) {
	case "A", "AAAA":
		// Compare addresses, not their spelling: "2001:DB8::1" equals "2001:db8::1".
		ipA, errA := netip.ParseAddr(a.Data)
		ipB, errB := netip.ParseAddr(b.Data)
		if errA == nil && errB == nil {
			return ipA == ipB
		}
		return a.Data == b.Data
	case "CNAME", "ALIAS", "NS", "MX", "SRV":
		// Host names are case-insensitive, and the trailing dot is implied.
		return strings.EqualFold(strings.TrimSuffix(a.Data, "."), strings.TrimSuffix(b.Data, "."))
	case "TLSA":
		return strings.EqualFold(strings.ReplaceAll(a.Data, " ", ""), strings.ReplaceAll(b.Data, " ", ""))
	default:
		return a.Data == b.Data
	}
}

// sameIdentity reports whether the API takes two records of the same name and
// type for the same record and refuses to hold both. It keys an MX on its
// target alone, so two MX records that differ only in priority collide. Every
// other type is keyed on its whole value: a CAA on flags, tag and value, an
// SRV on priority, weight, port and target, a TLSA on all four fields.
func sameIdentity(a, b rfns.Record) bool {
	if strings.EqualFold(a.Type, "MX") {
		return sameTarget(a, b)
	}
	return sameData(a, b)
}

// recordIDOf returns the RecordID a record carries in its ProviderData.
func recordIDOf(record libdns.Record) (RecordID, bool) {
	var data any
	switch r := record.(type) {
	case libdns.Address:
		data = r.ProviderData
	case libdns.TXT:
		data = r.ProviderData
	case libdns.CNAME:
		data = r.ProviderData
	case libdns.NS:
		data = r.ProviderData
	case libdns.MX:
		data = r.ProviderData
	case libdns.SRV:
		data = r.ProviderData
	case libdns.CAA:
		data = r.ProviderData
	case libdns.ServiceBinding:
		data = r.ProviderData
	}
	id, ok := data.(RecordID)
	return id, ok && id > 0
}

// sameTarget reports whether two API records of the same name and type hold
// the same "data" value, ignoring priority and the other parameters.
func sameTarget(a, b rfns.Record) bool {
	a.Priority, a.Weight, a.Port, a.Flags, a.Tag = nil, nil, nil, nil, nil
	a.Usage, a.Selector, a.MatchingType = nil, nil, nil
	b.Priority, b.Weight, b.Port, b.Flags, b.Tag = nil, nil, nil, nil, nil
	b.Usage, b.Selector, b.MatchingType = nil, nil, nil
	return sameData(a, b)
}

func sameInt(a, b *int) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}
