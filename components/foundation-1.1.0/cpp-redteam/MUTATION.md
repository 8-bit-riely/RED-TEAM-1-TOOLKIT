# Mutation watch

Compares two explicitly supplied, already-captured TSV snapshots on Linux.
No discovery, crawling, hashing of unknown files, monitoring daemon, network
access, or model invocation is performed. This is a deterministic change report,
not a malware verdict or proof of who caused a change.

## Snapshot contract

Use LF or CRLF and exactly one of these headers:

```tsv
id	sha256
```

```tsv
id	sha256	category
```

The following lines have exactly the same number of tab-separated fields as
the header. An empty snapshot contains only its header. Object IDs are unique
within each snapshot and case-sensitive. Category is optional *as a column*;
if present it must be non-empty. IDs (maximum 128 bytes) and categories
(maximum 48 bytes) contain only ASCII letters, digits, underscore, hyphen, dot,
colon and slash. Digests must be 64 hexadecimal characters and are normalized
to lower case. No quotes, duplicate keys, blanks or arbitrary data. The caller
provides the SHA-256 digests computed from its own authorized artifact export.
The comparator does not open paths named by IDs or authenticate digest provenance.

Examples of sensible categories: `model`, `policy`, `memory`, `telemetry`.
A category records an object's class, not whether that object is trustworthy.

Inputs are bounded to 1 MiB, 10,000 rows and 256 bytes per line. Both paths must
be provided explicitly and identify readable regular files; hidden components,
symlink traversal and parent-directory components are rejected. Linux
descriptor-relative file access avoids following symlink ancestors. Files
changing during validation/reading are rejected where detected. There is no
directory traversal beyond resolving the two explicit paths. No file modification
occurs. Non-Linux builds fail closed for filesystem reads.

## Result

The module emits compact deterministic JSON, schema
`jim.aegis.mutation/1`, with added, removed, changed and unchanged counts.
Each event contains its object ID and the before/after digest and category
as applicable. Digest changes and category changes are counted independently
and may overlap. Different category headers are supported; absent categories
are represented by null, and moving between an absent and present category
is counted as category change. Events are sorted lexicographically by ID.
Changed rows might reflect legitimate changes, incomplete captures, bad input,
drift or compromise; the comparator does not distinguish them by itself.
Unchanged rows are not emitted as individual events.

Exit code 0 means inputs were valid and compared successfully (including when
changes exist); 2 indicates invalid input or a file read rejection. Code 3
indicates internal processing or output failure; a failed output stream can
leave a truncated receipt and is never reported as success. No partial report
is generated for rejected input. A self-test exercises deterministic comparison,
rejection rules, row and byte bounds, and path validation.

## Representation watch

Optional analysis for two explicitly supplied, previously recorded numeric
feature-vector telemetry snapshots. Both use an exact header with consecutive
feature columns beginning at zero, for example:

```tsv
id	f0	f1	f2
layer-0	1.0	-0.5	0
layer-1	0.2	0.4	0.9
```

IDs must use the same identifier syntax and be unique. Both snapshots must
declare the same number of dimensions (1–64), in the same coordinate order.
Values are finite decimal literals of up to 32 bytes, including scientific
notation such as `-2.5e+3`; leading plus, spaces, NaN, infinity, underflow/
overflow during parsing, and magnitudes above 1e100 are rejected. As with
digest comparison, each input is limited to 1 MiB and 10,000 records.
The same explicit regular-file validation applies. No model is called.
The caller is responsible for comparing genuinely aligned, meaningfully
comparable telemetry produced in the same representation space.

Result schema `jim.aegis.representation/1` reports the number of paired, new,
and missing IDs. Each paired event reports cosine similarity (null if either
vector has zero norm), before/after Euclidean norms, and signed norm delta
(after norm minus before norm). Computation uses stable norms and normalized
products; small floating-point differences across architectures are possible.
Raw feature vectors are not emitted. The measures quantify only geometric
change in caller-provided data: they cannot establish what a representation
means, detect an attack or explain a model's intent. No threshold or malignancy
classifier is provided. Exit codes and rejection behavior match Mutation Watch.
