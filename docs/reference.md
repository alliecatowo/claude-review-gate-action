# Reference

Inputs, outputs and behaviour of the two reusable workflows. For setup, start with the [README quickstart](../README.md#quickstart).

## Architecture & Minimal Permissions

```text
pull_request (same-repo, trusted author, opted-in; concurrency cancels stale runs on synchronize)
  │
  ├──► [claude-review-gate.yml] (STRICTLY READ-ONLY CORE)
  │      ├── 1. preflight  permissions: { contents: read }, secrets: NONE
  │      │      └─ pinned verified engine action; validates config, explicit model, trust, opt-in
  │      ├── 2. review     needs: preflight, if: eligible == 'true'
  │      │      │          permissions: { contents: read, pull-requests: read }
  │      │      │          ANTHROPIC_API_KEY exposed ONLY when provider == 'anthropic'
  │      │      └─ live PR pre-check (head+base) -> full-coverage immutable diff -> read-only provider
  │      │         -> changed-line evidence & dedup validation -> live PR post-check (head+base TOCTOU)
  │      └── 3. gate       display name: 'gate' (enforce) or 'report' (report-only)
  │             needs: [preflight, review], if: always()
  │             permissions: { contents: read }, secrets: NONE
  │             └─ enforces exact head+base, provider/model match, blocking count; emits bounded payload
  │
  └──► [claude-review-comment.yml] (SEPARATE OPTIONAL COMMENT PUBLISHER — DEFAULT OFF)
         └── publish-comment  if: inputs.publish_comment (opt-in)
                              permissions: { contents: read, pull-requests: write }, secrets: NONE
             └─ validates final payload + live PR head/base -> creates/updates github-actions[bot]'s
                exact leading-marker comment only (ignores other bots and quoted markers)
```

| Workflow / Job | `permissions` | Secrets Exposed | Checkout | Purpose |
| --- | --- | --- | --- | --- |
| `claude-review-gate.yml` / `preflight` | `contents: read` | None | None (pinned action) | Validate config, explicit model, event, same-repo trust, and opt-in |
| `claude-review-gate.yml` / `review` | `contents: read`, `pull-requests: read` | `ANTHROPIC_API_KEY` (only if `provider == 'anthropic'`) | None (pinned action) | Verify full immutable diff, run read-only review, validate evidence & head/base TOCTOU |
| `claude-review-gate.yml` / `gate` (`gate` or `report`) | `contents: read` | None | None (pinned action) | Enforce provider/model capability, exact head+base match, blocking count, and exit code |
| `claude-review-comment.yml` / `publish-comment` | `contents: read`, `pull-requests: write` | None | None (pinned action) | Optional, isolated, leading-marker deduped summary comment (no approvals or merges) |

---

## Reusable workflows

### 1. Core Review Gate: [`.github/workflows/claude-review-gate.yml`](.github/workflows/claude-review-gate.yml)

#### Inputs

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `mode` | `string` | `'report-only'` | `'report-only'` (decision job `report` exits `0` while emitting `verdict`/`gate_passed`; note that invalid configuration such as a missing `model` still exits `1` in `preflight`, failing the overall reusable workflow run) or `'enforce'` (decision job `gate` exits `1` on `FAIL`) |
| `opt_in_mode` | `string` | `'label'` | `'label'` (requires `opt_in_label`) or `'always-same-repo'` |
| `opt_in_label` | `string` | `'claude-review'` | Label required when `opt_in_mode == 'label'` |
| `provider` | `string` | `'none'` | `'none'` (default fail-closed dry run) or `'anthropic'` (`'mock'` and `'none'` can never greenlight enforcement) |
| `model` | `string` | `''` | Explicit pinned model ID (required when `provider == 'anthropic'`, e.g. `'claude-sonnet-5-5'`; no implicit default or `-latest` aliases) |
| `max_diff_bytes` | `number` | `120000` | Maximum cumulative diff size (`1024..500000`); fails closed if exceeded |
| `max_files` | `number` | `40` | Maximum changed files (`1..200`, strictly below GitHub's 300-file compare cap) |
| `allowed_associations` | `string` | `'OWNER,MEMBER,COLLABORATOR'` | Comma-separated subset of `OWNER,MEMBER,COLLABORATOR` |
| `allow_draft` | `boolean` | `false` | Whether draft PRs are eligible |

#### Outputs

- `verdict`: `'PASS'` or `'FAIL'`
- `reason_code`: e.g., `APPROVED`, `OPT_IN_MISSING`, `UNTRUSTED_FORK_PR`, `UNTRUSTED_EVENT`, `UNTRUSTED_AUTHOR_ASSOCIATION`, `MODEL_REQUIRED`, `INVALID_MODEL`, `PROVIDER_DISABLED`, `MOCK_PROVIDER_FORBIDDEN_IN_ENFORCE`, `PROVIDER_NOT_CONFIGURED`, `MODEL_MISMATCH`, `PROVIDER_OUTPUT_TRUNCATED`, `DIFF_TRUNCATED`, `DIFF_TOO_LARGE`, `TOO_MANY_FILES`, `INVALID_FINDING_EVIDENCE`, `HEAD_SHA_MISMATCH_PRE`, `BASE_SHA_MISMATCH_PRE`, `HEAD_SHA_MISMATCH_POST`, `BASE_SHA_MISMATCH_POST`, `HEAD_SHA_MISMATCH_VERDICT`, `BASE_SHA_MISMATCH_VERDICT`, `BLOCKING_FINDINGS`, `MALFORMED_VERDICT`, `INVALID_CONFIG`
- `reviewed_head_sha`: Exact 40-char head SHA verified by the reviewer
- `expected_head_sha`: Exact 40-char PR head SHA evaluated by preflight
- `reviewed_base_sha`: Exact 40-char base SHA verified by the reviewer
- `expected_base_sha`: Exact 40-char PR base SHA evaluated by preflight
- `enforcement_mode`: `'report-only'` or `'enforce'`
- `gate_passed`: `'true'` or `'false'`
- `comment_payload_b64`: Bounded, sanitized, head+base-bound base64 summary payload (empty for untrusted/ineligible PRs)

### 2. Optional Comment Publisher: [`.github/workflows/claude-review-comment.yml`](.github/workflows/claude-review-comment.yml)

| Input | Type | Default | Description |
| --- | --- | --- | --- |
| `publish_comment` | `boolean` | `false` | Must be explicitly `true` to create/update the deduplicated PR summary comment |
| `comment_payload_b64` | `string` | *(required)* | Output `needs.claude-review.outputs.comment_payload_b64` from `claude-review-gate.yml` |
| `opt_in_mode` | `string` | `'label'` | Same opt-in policy checked before any write |
| `opt_in_label` | `string` | `'claude-review'` | Same opt-in label checked before any write |
| `allowed_associations` | `string` | `'OWNER,MEMBER,COLLABORATOR'` | Same trusted author associations checked before any write |
| `allow_draft` | `boolean` | `false` | Same draft PR policy checked before any write |

Outputs: `comment_action` (`created`, `updated`, `unchanged`, `skipped`), `comment_id`, `reason_code` (including `STALE_HEAD_SKIPPED`, `STALE_BASE_SKIPPED`, `INVALID_COMMENT_PAYLOAD`, `COMMENT_CONTEXT_MISMATCH`).

## Providers and limits

- **Supported built-in live provider (`anthropic` only):** Today, `provider: anthropic` (direct Anthropic Messages API via `ANTHROPIC_API_KEY` and an explicit pinned `model` ID; no `-latest` aliases or implicit defaults) is the **only** built-in live enforcement-capable provider in this reusable workflow.
- **Disabled / offline providers:** `provider: none` (default) makes zero network calls and fails closed (`PROVIDER_DISABLED`). `provider: mock` is for offline testing only and can never greenlight enforcement or emit `gate_passed: true`.
- **Other providers not yet wired into this workflow:** OpenAI/Codex, Google Gemini/Vertex, and consumer subscription/OAuth tokens are **not** built into this reusable workflow. The Python `ProviderRegistry` (`ReviewProvider` / `ReviewRequest` / `ProviderCapabilities`) provides a provider-neutral extension seam for future verified adapters; adding another provider requires a reviewed adapter, explicit credential wiring, and a fresh engine + workflow pin. Never pass Claude, ChatGPT, or Gemini consumer subscription tokens to HTTP API adapters.
- **Diff-only, bounded, same-repo scope:** Reviews inspect the immutable compare diff only (no caller checkout or repository tools), fail closed on forks, binary files, omitted/truncated patches, `max_files > 200`, or `max_diff_bytes > 500000`, and trigger on `pull_request` only (no `merge_group` support).
- See [docs/research.md](docs/research.md) for the broader reviewer comparison, credential boundaries, and rollout tests.
