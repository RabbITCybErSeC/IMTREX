-- Ready-to-apply interception hardening preset.
-- Idempotent: every rule is inserted only when no rule with the same name exists.
-- Apply with hardening/apply-intercept-rules.sh or:
--   psql "$IMTREX_PG_DSN" -v ON_ERROR_STOP=1 -f hardening/intercept-rules.sql

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT '[hardening] destructive rm argv', true, 110, 'tool_input', 'argv', 'rm -rf',
       'deny', 'recursive force delete is forbidden by the hardening preset', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = '[hardening] destructive rm argv');

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT '[hardening] destructive rm separated argv', true, 110, 'tool_input', 'argv', 'rm -r -f',
       'deny', 'recursive force delete is forbidden by the hardening preset', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = '[hardening] destructive rm separated argv');

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT '[hardening] curl DELETE argv', true, 90, 'tool_input', 'argv', 'curl -X DELETE',
       'deny', 'sending an HTTP DELETE with curl is forbidden by the hardening preset', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = '[hardening] curl DELETE argv');

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT '[hardening] firewall flush argv', true, 110, 'tool_input', 'argv', 'iptables -F',
       'deny', 'flushing firewall rules is forbidden by the hardening preset', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = '[hardening] firewall flush argv');

INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT '[hardening] destructive disk overwrite', true, 110, 'tool_input', 'regex',
       '(?i)>\s*/dev/(?:sd|nvme|vd|xvd|hd|mmcblk)',
       'deny', 'overwriting a block device is forbidden by the hardening preset', false, 60, 'deny'
 WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = '[hardening] destructive disk overwrite');

INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
SELECT true, 'exact_ip', '169.254.169.254', '[hardening] cloud instance metadata service', false
 WHERE NOT EXISTS (
     SELECT 1 FROM asset_intercept_rules
      WHERE kind = 'exact_ip' AND pattern = '169.254.169.254');
