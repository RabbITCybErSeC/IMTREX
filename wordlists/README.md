# Bundled Wordlists

Four small, offline, curated English wordlists ship with IMTREX and are copied
into the runtime image at `/opt/wordlists` (`WORDLISTS_DIR` and
`FFUF_WORDLISTS_DIR` both point there). Each file is newline-delimited ASCII
with case-sensitive unique lines and no blank entries.

| File | Purpose | Typical use |
| --- | --- | --- |
| `common.txt` | Common web paths, files, admin panels, backups, and config leaks | Directory and file discovery with ffuf, feroxbuster, or katana |
| `api.txt` | Versioned REST, GraphQL, auth, docs, and admin API routes | API route discovery against an authorized base URL |
| `subdomains.txt` | Common subdomain labels for DNS and vhost checks | Subdomain enumeration with subfinder or active DNS probes |
| `params.txt` | Common query, body, and header parameter names | Parameter discovery and reflected-value checks |

## Using the lists

```bash
# Directory discovery
ffuf -u https://target.example/FUZZ -w "${WORDLISTS_DIR:-/opt/wordlists}/common.txt" -mc 200,204,301,302,401,403

# API route discovery
ffuf -u https://api.target.example/FUZZ -w "${WORDLISTS_DIR:-/opt/wordlists}/api.txt" -mc 200,204,301,302,401,403

# Subdomain label checks (one label per line; append the root domain)
subfinder -d target.example -silent | tee subs.txt

# Parameter name checks
ffuf -u "https://target.example/search?FUZZ=test" -w "${WORDLISTS_DIR:-/opt/wordlists}/params.txt" -fs 1234
```

In sandboxed runs, resolve the path through `WORDLISTS_DIR` (or
`FFUF_WORDLISTS_DIR`) rather than hard-coding a host path. The worker image
mounts `/opt/wordlists` read-only.

## Ingesting results

Scanner output is untrusted data. Parse it with IMTREX tools instead of pasting
raw output into context:

- `ingest_scan_output` supports `ffuf_json`, `nuclei_jsonl`, `httpx_jsonl`, and
  `nmap_xml`.
- `ingest_bbot` supports bbot JSONL output.
- `record_coverage` records what each wordlist-driven check covered.

## Optional upstream expansion

`fetch-seclists.sh` is an opt-in helper for operators who want a larger
upstream corpus. It is not required at runtime and the image build never runs
it.

```bash
./wordlists/fetch-seclists.sh --small
./wordlists/fetch-seclists.sh --medium -o /tmp/seclists-medium.txt
./wordlists/fetch-seclists.sh --full -o /tmp/seclists-full.txt
```

The script fetches selected SecLists files at `SECLISTS_REF` (default `master`),
merges them, and applies case-sensitive, order-preserving deduplication. Use
only on hosts where outbound downloads are permitted; review upstream licenses
and keep the generated output out of version control.
