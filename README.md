regfish for [`libdns`](https://github.com/libdns/libdns)
=======================

[![Go Reference](https://pkg.go.dev/badge/github.com/libdns/regfish.svg)](https://pkg.go.dev/github.com/libdns/regfish)

This package implements the [libdns interfaces](https://github.com/libdns/libdns) for the [regfish DNS API](https://regfish.com/docs), allowing you to manage DNS records.

## Configuration

The provider needs a regfish API key (regfish dash: Account, Security, API keys):

```go
provider := &regfish.Provider{APIToken: os.Getenv("REGFISH_API_KEY")}
```

In JSON the key is `api_token`:

```json
{ "api_token": "REGFISH_API_KEY" }
```

Before this field carried a JSON tag the key was `APIToken`. Adjust configurations that still use it. (The Caddy module [caddy-dns/regfish](https://github.com/caddy-dns/regfish) accepts `api_key`, `api_token` and `APIToken`.)

### Permissions

Create a key with roles rather than one without: a key without roles has full access to the account, including domain transfers. In the dash the role **DNS write** grants what this provider needs:

- `dns:write` to create, change and delete records.
- `dns:read` to list a zone. `GetRecords`, `SetRecords` and a `DeleteRecords` that matches by name, type and value need it.

Without `dns:read`, `DeleteRecords` still removes records that this provider returned earlier and that name their type and value: they carry their regfish ID (see below). That is the path an ACME client such as Caddy takes when it removes a challenge record, so issuing certificates works with `dns:write` alone.

Either right covers every zone of the account. If a domain is protected by the Domain Guardian, exempt the key on the domain's protection page, otherwise every change is refused.

## Record types

| Type | libdns type | Notes |
| --- | --- | --- |
| A, AAAA | `libdns.Address` | |
| TXT | `libdns.TXT` | |
| CNAME | `libdns.CNAME` | |
| MX | `libdns.MX` | |
| SRV | `libdns.SRV` | |
| CAA | `libdns.CAA` | |
| ALIAS, TLSA | `libdns.RR` | TLSA data is `usage selector matching-type hex` |
| PTR and others | `libdns.RR` | read only, the API does not write them |

NS records are not part of `GetRecords`: the record list of the API leaves them out. The nameservers of a domain are managed through the domain, not the zone.

A generic `libdns.RR` is parsed into its specific type before it is sent, so `libdns.RR{Type: "MX", Data: "10 mail.example.com."}` works like the typed record.

Target hosts (CNAME, MX, SRV, ALIAS) are sent fully qualified. A target without a trailing dot is taken to be fully qualified already.

The API accepts TTLs from 60 to 86400 seconds. A record without a TTL gets the API default of 86400 seconds.

## Behaviour

- `AppendRecords` creates records. A record with the same name, type and value as an existing one is rejected by the API.
- `SetRecords` makes the input the only members of its RRsets: for every name and type in the input, other records of that name and type are removed. A record that only needs a new value is updated in place. The API has no transactions, so the change is applied record by record.
- `DeleteRecords` deletes matching records. Type, TTL and value act as wildcards when left empty, and records that do not exist are ignored. The name must always be given, use `@` for the zone apex.
- Records regfish manages itself (the API reports them as `auto`) are protected: a wildcard delete skips them, and `SetRecords` refuses an RRset in which it would have to replace one. Deleting such a record by its exact type and value works.
- Every call validates its whole input before the first write. A record without a name or with a name outside of the zone is rejected.
- The API finds the zone from the record name. Asked for a sub-domain of a zone, the provider only reads and changes records at or below that sub-domain.
- The API identifies a record by name, type and value. For an MX the value is the target alone, so two MX records with the same target and different priorities cannot exist side by side. Every other type is identified by its whole value: `CAA 0 issue "letsencrypt.org"` and `CAA 0 issuewild "letsencrypt.org"` can, and so can two SRV records that differ only in port.
- Records this provider returns carry their regfish ID in `ProviderData` as a `RecordID`. Generic `libdns.RR` values (ALIAS, TLSA) have no such field.
- An answer of the API to a create or update that lacks the record, its ID or its value is returned as an error, never as a record with empty fields, which a later `DeleteRecords` would read as wildcards.
- Reads and deletes are retried twice after a connection error, HTTP 429 or a 5xx, within about a second. A Domain Guardian refusal is not retried, and neither are creates and updates: a repeated create would fail as a duplicate of the record the first attempt made.
- Errors carry the HTTP status, the regfish error code and the message of the API, for example `regfish: request failed with status code 417 (code 15003): ...`.

All methods honour the context, also while they wait for another call of the same provider, and are safe for concurrent use.

## Testing

`go test ./...` runs against an in-memory stand-in for the API and needs no credentials.

The integration test talks to the live API and writes real records below `libdns-test` in a zone of your account, which it removes again:

```
RF_API_KEY=... RF_TEST_ZONE=example.com go test -tags integration -run TestIntegration -v
```

## Notes

This project was authored to support the needs of [Caddy Server](https://caddyserver.com), see [caddy-dns/regfish](https://github.com/caddy-dns/regfish).
