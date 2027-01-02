package db

import (
	"encoding/json"
	"time"
)

const settingLLMRetryPolicy = "llm_retry_policy"

func (rule RetryRule) Interval() time.Duration {
	if rule.IntervalMS <= 0 {
		return 0
	}
	return time.Duration(rule.IntervalMS) * time.Millisecond
}

func (rule RetryRule) Or(fallback RetryRule) RetryRule {
	if rule.Attempts == 0 {
		rule.Attempts = fallback.Attempts
	}
	if rule.IntervalMS == 0 {
		rule.IntervalMS = fallback.IntervalMS
	}
	return rule
}

const (
	maxRetryAttempts   = 20
	maxRetryIntervalMS = 3600_000
)

func (rule RetryRule) Clamped() RetryRule {
	if rule.Attempts < -1 {
		rule.Attempts = -1
	}
	if rule.Attempts > maxRetryAttempts {
		rule.Attempts = maxRetryAttempts
	}
	if rule.IntervalMS < 0 {
		rule.IntervalMS = 0
	}
	if rule.IntervalMS > maxRetryIntervalMS {
		rule.IntervalMS = maxRetryIntervalMS
	}
	return rule
}

func (override RetryOverride) Clamped() RetryOverride {
	override.Connect, override.Empty, override.Stream = override.Connect.Clamped(), override.Empty.Clamped(), override.Stream.Clamped()
	return override
}

func (policy LLMRetryPolicy) Clamped() LLMRetryPolicy {
	policy.Connect, policy.Empty, policy.Stream = policy.Connect.Clamped(), policy.Empty.Clamped(), policy.Stream.Clamped()
	policy.Breaker, policy.Intent = policy.Breaker.Clamped(), policy.Intent.Clamped()
	return policy
}

func (store *Store) LLMRetryPolicy() LLMRetryPolicy {
	var policy LLMRetryPolicy
	if store == nil {
		return policy
	}
	raw, ok, err := store.GetSetting(settingLLMRetryPolicy)
	if err != nil || !ok || raw == "" {
		return policy
	}
	if err := json.Unmarshal([]byte(raw), &policy); err != nil {
		return LLMRetryPolicy{}
	}
	return policy.Clamped()
}

func (store *Store) SetLLMRetryPolicy(policy LLMRetryPolicy) error {
	raw, err := json.Marshal(policy.Clamped())
	if err != nil {
		return err
	}
	return store.SetSetting(settingLLMRetryPolicy, string(raw))
}
