# Maintaining releases and pins

## Offline checks

Run the full offline unit, diff-truncation, evidence, comment-publisher, workflow-path, and static-security test suite locally (zero live provider calls, zero secrets):

```bash
PYTHONPATH=src python3 -m unittest discover -s tests -v
actionlint .github/workflows/*.yml examples/*.yml
jactionlint --strict-exit
jactionlint --profile correctness --strict-exit
zizmor --offline --pedantic .github/workflows/ .github/actions/
```

### Maintaining the Immutable Engine & Workflow Pins

Because `.github/workflows/claude-review-gate.yml` and `.github/workflows/claude-review-comment.yml` pin the trusted composite action `alliecatowo/claude-review-gate-action/.github/actions/engine@<ENGINE_SHA>` and its cryptographic SHA-256 package digest (`expected_engine_digest`), and callers pin the resulting workflow commit `<WORKFLOW_SHA>`:

1. Commit changes to `src/claude_review_gate/` and `.github/actions/engine/` in a dedicated engine commit first. Preserve commit ancestry on merge (merge commit or fast-forward—never squash or rewrite away reachable ancestor pins).
2. Compute the new engine SHA and digest:
   ```bash
   git rev-parse HEAD
   PYTHONPATH=src python3 -m claude_review_gate.cli engine-digest
   ```
3. Update `@<ENGINE_SHA>`, `expected_engine_sha`, and `expected_engine_digest` in `.github/workflows/claude-review-gate.yml` and `.github/workflows/claude-review-comment.yml`, and commit both workflows together.
4. Pin [`.github/workflows/consumer-smoke.yml`](.github/workflows/consumer-smoke.yml) and `examples/caller-*.yml` to that workflow commit SHA, commit, and run `PYTHONPATH=src python3 -m unittest discover -s tests -v` in a full (non-shallow) checkout to verify both pins, ancestor reachability, and the package digest.

Preflight, gate, and optional publishing request `contents: read` solely to resolve the pinned engine action; none checks out caller code or receives provider credentials.
