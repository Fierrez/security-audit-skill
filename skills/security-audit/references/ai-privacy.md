# AI / LLM privacy and security

Applies when the project calls or hosts models: OpenAI, Anthropic, Gemini, Groq, Mistral, Hugging Face inference, Azure OpenAI, Bedrock, Ollama, LM Studio, vLLM, LangChain/LlamaIndex, embedding models, vector databases.

## 1. Map the boundary

```
Private user data → [prompt assembly] → AI processing → (external provider | local model)
```

Find every call site and answer: is the model **external** (data leaves your infrastructure) or **local/self-hosted** (data stays, but logging/caching/vector stores still apply)? Flag unexpected external transmission, e.g. a "local" feature that actually falls back to a hosted API, or an analytics/observability SDK that records prompts.

## 2. What goes into prompts

Inspect system prompts, user prompts, retrieved context (RAG), tool/function results, and conversation history for: resumes and candidate profiles, emails, phone numbers, assessment results, employee records, documents, raw database rows, API keys or connection strings accidentally templated in, other users' data pulled into context.

Ask: is the minimum necessary data sent? Are identifiers redacted or pseudonymized first? Is there an allow-list of fields? Can one user's data end up in another user's context (shared conversation memory, shared cache, mis-scoped retrieval)?

## 3. Where AI data is stored or leaked

- Prompts/responses in application logs, traces (LangSmith, Helicone, Langfuse, OpenTelemetry), analytics, error reports
- Request/response tables, chat-history tables: who can read them, how long kept, are they scoped per user/tenant
- Response and embedding caches keyed without user/tenant scope
- Vector databases: embeddings of private text are still personal data; check access control, tenant filtering, deletion on user removal
- Provider-side retention/training settings: unverifiable from code; flag as unknown and recommend checking account/data-processing terms and zero-retention options

## 4. LLM-specific security

- **Prompt injection:** untrusted content (uploaded resumes, web pages, emails, DB text) concatenated into prompts that can trigger tools or reveal other data
- **Excessive agency:** tools that can write/delete/send/execute with the user's or a service's broad privileges, with no confirmation or scoping
- **Insecure output handling:** model output rendered as HTML/markdown, executed as code/SQL/shell, or used as a URL/path without validation
- **Secrets in prompts:** system prompts containing credentials or internal details assumed to be private
- **Authorization:** AI endpoints answering with data the caller couldn't fetch directly (RAG bypassing access control)
- **Abuse and cost:** AI endpoints with no auth, rate limit, or token cap (denial-of-wallet)
- **Decision impact:** AI-generated scores or summaries about people (hiring, grading, credit) stored or exposed; flag fairness/transparency/human-review concerns as privacy findings

## Severity hints

Sensitive PII sent to an external provider with no documented basis or minimization → Medium/High by data class. Cross-user leakage via shared context/cache → High. Prompt-injectable tool with write/exec privileges reachable by untrusted input → High/Critical. Prompts in debug logs → Medium.
