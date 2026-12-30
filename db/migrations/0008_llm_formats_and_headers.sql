-- 0008_llm_formats_and_headers: widen llm_profiles formats to include keyless
-- Ollama and AWS Bedrock Gateway, and add encrypted custom HTTP headers and a
-- per-profile User-Agent.
ALTER TABLE llm_profiles DROP CONSTRAINT IF EXISTS llm_profiles_format_check;
ALTER TABLE llm_profiles ADD CONSTRAINT llm_profiles_format_check
    CHECK (format IN ('openai','anthropic','openai-responses','ollama','bedrock-gateway'));

ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS custom_headers_enc TEXT NOT NULL DEFAULT '';
ALTER TABLE llm_profiles ADD COLUMN IF NOT EXISTS user_agent TEXT NOT NULL DEFAULT '';
