# Claude Review Gate

[![Policy tests](https://github.com/alliecatowo/claude-review-gate-action/actions/workflows/policy-tests.yml/badge.svg?branch=main)](https://github.com/alliecatowo/claude-review-gate-action/actions/workflows/policy-tests.yml)
[![Consumer smoke](https://github.com/alliecatowo/claude-review-gate-action/actions/workflows/consumer-smoke.yml/badge.svg?branch=main)](https://github.com/alliecatowo/claude-review-gate-action/actions/workflows/consumer-smoke.yml)
[![Release](https://img.shields.io/github/v/release/alliecatowo/claude-review-gate-action?include_prereleases&sort=semver)](https://github.com/alliecatowo/claude-review-gate-action/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue)](#license)

Claude Review Gate adds a Claude code review to your pull requests as a GitHub Actions check. It reads the exact pull request diff, asks Claude for a structured review, and reports a verdict tied to the exact head and base commits. It never approves, merges or pushes. It can post findings as a PR comment, and it can block merges once you trust it.

It is built to fail closed. Forks, drafts, oversized diffs, stale commits, missing configuration and malformed model output all produce a `FAIL` verdict with a reason code, never a silent pass.

## Quickstart

You need a repository on GitHub and five minutes. Start with a dry run that makes no API calls, then turn Claude on.

### 1. Add the workflow

Create `.github/workflows/claude-review.yml`:

```yaml
name: Claude Review

on:
  pull_request:
    types: [opened, synchronize, reopened, labeled, ready_for_review]

concurrency:
  # Only a new push cancels an older review. Adding an unrelated label does not.
  group: claude-review-${{ github.event.pull_request.number }}-${{ github.event.action == 'synchronize' && 'push' || github.run_id }}
  cancel-in-progress: true

permissions: {}

jobs:
  claude-review:
    name: claude-review-advisory
    # Pin the commit SHA from the latest release. Never use @main or a tag.
    uses: alliecatowo/claude-review-gate-action/.github/workflows/claude-review-gate.yml@e3733e3edf8d76d85abc360be8f9884d026c34d2
    permissions:
      contents: read # resolve the pinned engine, read the compare diff
      pull-requests: read # read PR metadata, recheck head and base
    with:
      mode: report-only
      opt_in_mode: label
      opt_in_label: claude-review
      provider: none   # dry run: no network calls
      model: ""
```

The same file is in [`examples/quickstart.yml`](examples/quickstart.yml).

### 2. Try the dry run

1. Create a label named `claude-review` in the repository.
2. Open a pull request from a branch in the same repository and add the label.
3. Open the check `claude-review-advisory / report`. It passes and reports `verdict=FAIL`, `reason_code=PROVIDER_DISABLED`. That is the expected dry-run result. It shows the workflow resolved, checked eligibility and bound the exact commits.

### 3. Turn Claude on

1. Create an API key in the [Claude Console](https://platform.claude.com/). Use a workspace-scoped key so you can cap its spend.
2. Add it as a repository secret named `ANTHROPIC_API_KEY` (**Settings → Secrets and variables → Actions**).
3. Change the job's `with:` block and pass the secret explicitly:

```yaml
    with:
      mode: report-only
      opt_in_mode: label
      opt_in_label: claude-review
      provider: anthropic
      model: claude-sonnet-5-5   # an exact model ID; aliases like -latest are refused
    secrets:
      ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
```

Push a commit to the labelled PR. The `report` check now shows Claude's verdict, findings and the reviewed commits.

### 4. Optional next steps

- **Post the findings as a PR comment.** Use [`examples/caller-with-optional-comment.yml`](examples/caller-with-optional-comment.yml). A separate job holds the write permission, and it never sees the API key.
- **Review every same-repository PR without a label.** Set `opt_in_mode: always-same-repo`.
- **Block merges on blocking findings.** Use [`examples/caller-enforced-gate.yml`](examples/caller-enforced-gate.yml) and make `claude-review / gate` a required check. Read [Required checks, human review and auto-merge](docs/security-model.md#required-checks-human-review-and-auto-merge) first.

## Permissions

The caller grants only what each job needs. Nothing in this project can approve, merge or push.

| Where | Permission | Why |
| --- | --- | --- |
| Review job | `contents: read` | Resolve the pinned engine and read the compare diff |
| Review job | `pull-requests: read` | Read PR metadata and recheck the exact head and base |
| Review job | `ANTHROPIC_API_KEY` secret | Only with `provider: anthropic`. Pass it explicitly and never with `secrets: inherit` |
| Comment job (optional) | `pull-requests: write` | Create or update one summary comment. This job receives no API key |

GitHub does not give secrets to `pull_request` runs from forks. Fork PRs are refused before any API call.

## What gets sent to Claude

The review sends the full PR diff with file names and line numbers, the PR title and the first 4,000 characters of its body, the PR number and the two commit SHAs. The title, body and diff are marked as untrusted text in the prompt. The review sends no comments, no other repository files, and nothing from outside the repository. The diff is capped by `max_diff_bytes` (default 120 KB) and `max_files` (default 40). Anything committed in the diff goes to Anthropic, credentials included, so keep secrets out of commits as you would anyway.

## Pinning and upgrading

Callers pin a full 40-character commit SHA of this repository. The reusable workflow in turn pins its engine by SHA and verifies a SHA-256 digest of the engine code before running it. A moved tag or a compromised branch therefore cannot change what runs in your repository. Each [release](https://github.com/alliecatowo/claude-review-gate-action/releases) states the SHA to pin. To upgrade, replace the SHA in your `uses:` line.

## Troubleshooting

| You see | Meaning |
| --- | --- |
| `OPT_IN_MISSING` | The PR lacks the opt-in label, or the run started before you added it |
| `PROVIDER_DISABLED` | `provider: none`, the dry run. Expected until you turn Claude on |
| `MODEL_REQUIRED` / `INVALID_MODEL` | Set `model` to an exact model ID |
| `PROVIDER_NOT_CONFIGURED` | The `ANTHROPIC_API_KEY` secret is missing or was not passed under `secrets:` |
| `UNTRUSTED_FORK_PR` | Fork PRs are never reviewed |
| `DIFF_TOO_LARGE` / `TOO_MANY_FILES` / `DIFF_TRUNCATED` | The change is over the configured limits, or GitHub omitted part of the diff |
| `HEAD_SHA_MISMATCH_*` / `BASE_SHA_MISMATCH_*` | A push or base change happened during the review. The next run reviews the new commits |
| A cancelled check | A newer push replaced the run. With the concurrency group above, labels do not cancel runs |

All reason codes are listed in the [reference](docs/reference.md).

## Documentation

- [Reference](docs/reference.md): every input, output and reason code, the job layout, and provider limits
- [Security model](docs/security-model.md): guarantees, required checks, and a rollout checklist
- [Maintaining releases and pins](docs/maintaining.md): offline checks and the engine pin procedure
- [ApprovaBot in this repository](docs/approvabot.md): the owner-only reviewer that runs on this repo's own PRs
- [Background research](docs/research.md)

## Contributing

Bug reports and pull requests are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Report security issues privately as described in [SECURITY.md](SECURITY.md). This project follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT), at your option.

Unless you explicitly state otherwise, any contribution you intentionally submit for inclusion in this work, as defined in the Apache-2.0 license, is dual licensed as above, without any additional terms or conditions.
