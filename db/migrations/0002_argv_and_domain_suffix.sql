-- 0002_argv_and_domain_suffix: widen rule kinds and upgrade built-in rules.
--
-- shell-aware argv rules add match_type='argv'; asset deletion/suffix scopes add
-- kind='domain_suffix'. Existing operator edits and deleted built-in rules are
-- preserved: updates only touch rows that still contain the exact old seed text,
-- and new rules are inserted only when their name does not exist yet.

ALTER TABLE intercept_rules DROP CONSTRAINT IF EXISTS intercept_rules_match_type_check;
ALTER TABLE intercept_rules
    ADD CONSTRAINT intercept_rules_match_type_check
    CHECK (match_type IN ('string', 'regex', 'argv'));

ALTER TABLE asset_intercept_rules DROP CONSTRAINT IF EXISTS asset_intercept_rules_kind_check;
ALTER TABLE asset_intercept_rules
    ADD CONSTRAINT asset_intercept_rules_kind_check
    CHECK (kind IN (
        'exact_domain', 'exact_ip', 'exact_url',
        'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url',
        'domain_suffix', 'cidr'));

ALTER TABLE task_intercept_rules DROP CONSTRAINT IF EXISTS task_intercept_rules_kind_check;
ALTER TABLE task_intercept_rules
    ADD CONSTRAINT task_intercept_rules_kind_check
    CHECK (kind IN (
        'exact_domain', 'exact_ip', 'exact_url',
        'fuzzy_domain', 'fuzzy_ip', 'fuzzy_url',
        'domain_suffix', 'cidr'));

-- Upgrade the destructive-command seed only when it still matches the old text.
UPDATE intercept_rules
   SET pattern = $new$(?i)(?:\brm\s+(?:-[a-zA-Z]*[rR]\s+)?-[a-zA-Z]*[fF]\b|\brm\s+-[a-zA-Z]*[fF]\s+-[a-zA-Z]*[rR]\b|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{\s*:\|:&\s*;?\s*\}|\bshutdown\b|\breboot\b|>\s*/dev/(?:sd|nvme|vd|xvd|hd|mmcblk)|\biptables\b[^\n;]*\s(?:-F|--flush)\b|\bkill\s+(?:-(?:KILL|SIGKILL)|-s\s+KILL)\s+-1\b)$new$
 WHERE name = '[builtin] destructive system commands'
   AND pattern = $old$(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)$old$;

-- Upgrade the curl/wget DELETE seed to catch combined short flags such as
-- "curl -sX DELETE" while keeping the lowercase proxy flag "-x" distinct.
UPDATE intercept_rules
   SET pattern = $new$(?i:\bcurl\b)[^|\n&;"]{0,300}(?:-[A-Za-z]*X\s*(?i:delete)|--request\s+(?i:delete))|(?i:\bwget\b)[^|\n&;"]{0,300}--method[=\s]+(?i:delete)$new$
 WHERE name = '[builtin] curl / wget sending a DELETE request'
   AND pattern = $old$(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE$old$;

-- Upgrade the Python DELETE seed to also catch requests.request("DELETE", ...).
UPDATE intercept_rules
   SET pattern = $new$(?i)\b(?:(?:requests|httpx|aiohttp|urllib\.request)\.(?:delete|request)\s*\([^\n)]*['"]DELETE['"]|(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\()$new$
 WHERE name = '[builtin] Python HTTP client DELETE (requests/httpx/aiohttp)'
   AND pattern = $old$(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\($old$;

-- New coverage for installations that already ran the seed flags (fresh
-- installs also get the legacy rows from seedDefaultInterceptRules).
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $name$[builtin] destructive system commands (extended)$name$, true, 100, 'tool_input', 'regex',
       $pattern$(?i)(?:\brm\s+(?:-[a-zA-Z]*[rR]\s+)?-[a-zA-Z]*[fF]\b|\brm\s+-[a-zA-Z]*[fF]\s+-[a-zA-Z]*[rR]\b|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{\s*:\|:&\s*;?\s*\}|\bshutdown\b|\breboot\b|>\s*/dev/(?:sd|nvme|vd|xvd|hd|mmcblk)|\biptables\b[^\n;]*\s(?:-F|--flush)\b|\bkill\s+(?:-(?:KILL|SIGKILL)|-s\s+KILL)\s+-1\b)$pattern$,
       'deny',
       'destructive command refused (rm, mkfs, dd, fork bomb, shutdown/reboot, disk overwrite, firewall flush, or killing init)',
       false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $name$[builtin] destructive system commands (extended)$name$);

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $name$[builtin] curl DELETE argv$name$, true, 80, 'tool_input', 'argv', 'curl -X DELETE',
       'deny', 'sending an HTTP DELETE with curl is forbidden', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $name$[builtin] curl DELETE argv$name$);

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $name$[builtin] destructive rm argv$name$, true, 100, 'tool_input', 'argv', 'rm -rf',
       'deny', 'recursive force delete (rm -rf) is forbidden', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $name$[builtin] destructive rm argv$name$);

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $name$[builtin] destructive rm separated argv$name$, true, 100, 'tool_input', 'argv', 'rm -r -f',
       'deny', 'recursive force delete (rm -r -f) is forbidden', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $name$[builtin] destructive rm separated argv$name$);

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $name$[builtin] destructive rm uppercase argv$name$, true, 100, 'tool_input', 'argv', 'rm -R -f',
       'deny', 'recursive force delete (rm -R -f) is forbidden', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $name$[builtin] destructive rm uppercase argv$name$);

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $name$[builtin] destructive rm force first argv$name$, true, 100, 'tool_input', 'argv', 'rm -f -r',
       'deny', 'recursive force delete (rm -f -r) is forbidden', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $name$[builtin] destructive rm force first argv$name$);
