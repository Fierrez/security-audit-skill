# User data privacy & data flow

This is the analysis that separates an auditor from a scanner. Do it by tracing, not by grepping for the word "email".

## Step 1: Build the data inventory

Identify personal and sensitive data the system handles.

- **PII:** name, email, phone, address, date of birth, government/student/employee IDs, resume/CV, employment & education history, location, IP address, device identifiers
- **Sensitive:** passwords, auth tokens, financial data, health data, biometrics, background checks, private documents, assessments, performance evaluations, AI-generated profiles or scores about people
- **Children's data, special-category data** (health, religion, ethnicity, sexuality, union membership): flag higher sensitivity

Find them in: DB schemas/migrations/ORM models, form fields and API request types, upload handlers, analytics events, fixtures and seeds.

## Step 2: Trace each data class

For each class, answer all of these (put the result in the data-flow table in the report template):

| Question | Where to look |
|---|---|
| Where does it **enter**? | forms, APIs, imports, OAuth profile sync, uploads |
| Where is it **stored**? | DB tables/columns, object storage, caches, search indexes, vector DBs, local/browser storage, backups |
| Who can **access** it? | authz rules, admin tooling, support access, DB users, staff dashboards |
| Where is it **transmitted**? | internal services, queues, email/SMS, webhooks, analytics, error tracking, AI providers |
| Is it **logged**? | see `logging.md` |
| Is it sent to **third parties**? | SDK calls, tracking scripts, payment/email providers, LLM APIs |
| How long is it **retained**? | TTLs, deletion jobs, soft-delete flags, backup retention |
| Is it **exposed through APIs**? | response shapes (see `api-security.md`) |
| Is it protected **at rest and in transit**? | hashing/encryption, TLS, column encryption, key management |

```
User → Frontend → API → Backend → Database → Third-party service
```
Mark every arrow where sensitive data crosses a trust boundary, and what protects it there.

## Step 3: Privacy findings

Look for: collection beyond what the feature needs; sensitive fields returned unnecessarily; PII in URLs, logs, analytics, or error reports; no deletion/export path (user rights); no retention limits; soft-deleted data that is never purged; production data in dev/test fixtures; third-party SDKs receiving identifiers; consent/legal-basis gaps you can see evidence of (tracking before consent). Note regulations as *context* (GDPR, CCPA, the Philippine Data Privacy Act, HIPAA) without giving legal conclusions; recommend the user confirm with counsel.

## Output per finding

`Data → Source → Destination → Storage → Access → Exposure → Risk → Recommendation`

Example: `Candidate resume → upload API → external AI provider (prompt) → stored in provider logs? (unknown) → … → Risk: third-party disclosure of PII without documented controls.`

## Rules

Describe data shapes; don't reproduce real values from dumps or fixtures. Use "unknown" for provider-side retention and training policies you can't verify; recommend checking the provider's data-processing terms.
