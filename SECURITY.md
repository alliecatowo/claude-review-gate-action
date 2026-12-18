# Security policy

This project runs in other people's CI with access to their pull requests and, if configured, an Anthropic API key. We treat security reports as the top priority.

## Supported versions

Fixes land on `main` and ship in the next release. Callers pin a commit SHA, so a fix reaches you only when you move your pin to a release that contains it. Only the latest release receives fixes.

## Reporting a vulnerability

Please do not open a public issue, discussion or pull request.

1. Use [GitHub private vulnerability reporting](https://github.com/alliecatowo/claude-review-gate-action/security/advisories/new) for this repository.
2. Include the affected release or commit, a description, and steps to reproduce.

If you cannot use GitHub's form, email me@allisons.dev with the subject `[claude-review-gate security]`.

You should get an acknowledgement within 3 days. We will keep you informed and credit you in the advisory unless you prefer otherwise.

## In scope

- Anything that lets pull request content, a fork or another workflow gain write access, read a secret, or make the gate pass when it should fail
- Bypassing the engine pin or digest check
- Prompt injection that changes a verdict or the reviewed commits, or that leaks data
- Ways the comment publisher could write outside its one marked comment
