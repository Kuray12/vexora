import type { ConnectorCheck } from "@/lib/integrations"

export interface ProviderKindField {
  key: string
  label: string
  type: "url" | "text" | "password"
  required: boolean
  advanced?: boolean
  placeholder?: string
  help?: string
  default?: string
}

export interface ProviderKind {
  kind: "anthropic" | "openai_compatible" | "ollama"
  label: string
  description: string
  location: string
  default_pseudonymize: boolean
  fields: ProviderKindField[]
}

export interface AIProvider {
  id: string
  name: string
  kind: ProviderKind["kind"]
  base_url: string
  model: string
  api_key_configured: boolean
  api_key_updated_at: string | null
  active: boolean
  is_default?: boolean
  pseudonymize: boolean
  max_calls_per_hour: number
  max_output_tokens: number
  timeout_seconds: number
  last_test_at: string | null
  last_test_result: { ok: boolean; checks: ConnectorCheck[] } | null
  validated: boolean
  created_at: string
}

export interface AIInvocation {
  id: string
  created_at: string
  provider_name: string
  provider_kind: string
  model: string
  task: string
  run_id: string | null
  step_seq: number | null
  status: "succeeded" | "invalid_output" | "refused" | "error"
  attempts: number
  latency_ms: number | null
  input_tokens: number | null
  output_tokens: number | null
  pseudonymized: boolean
  entities_masked: number
  error: string | null
}

export type ProviderTestResult = { ok: boolean; checks: ConnectorCheck[] }
