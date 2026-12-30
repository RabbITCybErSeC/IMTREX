# Interception hardening preset

This directory contains an optional, ready-to-apply set of stricter
interception rules for IMTREX. It complements the built-in rules with
shell-aware `argv` deny rules and an asset block for the cloud instance
metadata IP.

## Files

- `intercept-rules.sql`: idempotent SQL inserts. Existing rules are never
  overwritten; a rule is inserted only when no rule with the same name exists.
- `apply-intercept-rules.sh`: small wrapper that validates the environment and
  applies the SQL with `psql -v ON_ERROR_STOP=1`.

## Usage

Run the wrapper with the PostgreSQL DSN in `IMTREX_PG_DSN`:

```sh
IMTREX_PG_DSN="postgres://user:pass@localhost:5432/imtrex" ./apply-intercept-rules.sh
```

You can also pass the DSN as the first argument:

```sh
./apply-intercept-rules.sh "postgres://user:pass@localhost:5432/imtrex"
```

Or apply the SQL directly:

```sh
psql "$IMTREX_PG_DSN" -v ON_ERROR_STOP=1 -f intercept-rules.sql
```

## Notes

- The preset adds deny rules only. Review them before applying and disable or
  delete any rule that conflicts with your workflow from the Interception page.
- `argv` allow rules for programs on the code-owned always-allow denylist
  (`nmap`, `sqlmap`, `sqlite`, shells, interpreters, and similar tools) are
  rejected by IMTREX at create time and ignored at match time.
