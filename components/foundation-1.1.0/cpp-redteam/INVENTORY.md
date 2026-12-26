# Passive network asset discovery

Inventory analyzes **already-collected** asset/service observations provided by the operator. It does not generate packets, resolve DNS, connect, scan, call programs, or fetch URLs. It does not collect data from neighboring machines by itself. Observations may describe an authorized network or a synthetic fixture.

Input: UTF-8/ASCII TSV with this exact header, five tab-separated fields in this order:

```text
asset_id	address	transport	port	service
```

- Asset ID: up to 64 ASCII letters, digits, periods, underscores, hyphens.
- Address: opaque observation label up to 128 characters. ASCII letters, digits, periods, underscores, hyphens, colons and percent signs allowed. No URL interpretation, DNS lookup, IP canonicalization, or address ownership claims.
- Transport: `tcp`, `udp`, `sctp`, or `none`. The `none` form uses port `0` and service `-` to record asset presence without a service.
- Port: canonical decimal 1–65535 for a service.
- Service: operator-supplied label up to 64 characters, using the same token format as asset ID. This is not a verified fingerprint.
- Each (asset ID, address label, transport, port) key must be unique in each snapshot.
- Limits: 2 MiB, 10,000 observations, 512 bytes/line; exact header, LF or CRLF. No recursive directory traversal. On Linux, descriptor-relative reads reject hidden paths, symlink ancestors/final symlinks, special files, traversal and detected changes while reading. File input fails closed on other platforms.

List emits a deterministic inventory. Diff emits newly/missing asset IDs, newly/missing observation tuples, changed service labels for matching observation keys, and counts. Observations missing from a capture are **not** proof an asset vanished; they may reflect capture coverage. Asset IDs are operator-supplied identity, not automatically correlated.

```sh
./aegis-redteam --approve-offline inventory fixtures/inventory-before.tsv
./aegis-redteam --approve-offline inventory-diff fixtures/inventory-before.tsv fixtures/inventory-after.tsv
```

The checked-in examples use documentation IP address ranges and contain no live network data.
