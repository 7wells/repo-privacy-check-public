# Repo Privacy Check

Reusable GitHub Action and workflow for detecting accidentally committed private data, credentials, host-specific configuration, and selected supply-chain indicators.

## Use the action

Pin the action to a reviewed release commit. Replace the placeholder below with the full commit SHA shown for that release. The action performs a current-tree scan by default:

```yaml
name: Privacy check

on:
  push:
  pull_request:

permissions:
  contents: read

jobs:
  privacy-check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false
      - uses: 7wells/repo-privacy-check-public@<FULL_RELEASE_COMMIT_SHA>
```

The action inputs are:

| Input | Default | Purpose |
| --- | --- | --- |
| `target-path` | `.` | Repository or directory to scan |
| `scan-mode` | `current` | Scan the working tree (`current`), staged Git index (`index`), or commits reachable from `HEAD` (`history`) |
| `include-ignored` | `false` | Include generated, dependency, cache, and Git-ignored paths |
| `history-attestations` | empty | Strict JSON attestations for exact reviewed historical findings; valid only with `history` |
| `report-path` | empty | Write a minimal redacted JSON report; review it before publishing |

## Reusable workflow

This repository also provides `.github/workflows/privacy-check.yml` as a reusable workflow. Call it from a workflow in the repository being checked:

```yaml
jobs:
  privacy-check:
    uses: 7wells/repo-privacy-check-public/.github/workflows/privacy-check.yml@<FULL_RELEASE_COMMIT_SHA>
```

The workflow checks out the caller repository with full history, runs current and history scans, and requires read-only repository contents permission. History mode scans the complete ancestor history reachable from the checked-out `HEAD`; unrelated local branches and other refs are outside that invocation's scope. The workflow does not upload reports or artifacts.

History mode requires that ancestor history to be complete locally. It rejects shallow repositories with exit status `2` rather than scanning only the available commits. Configure `actions/checkout` with `fetch-depth: 0`; the reusable workflow already does this. Current mode remains available in shallow checkouts. The scanner never fetches missing history.

When present, the reusable workflow passes the caller's
`.privacy-history-attestations.json` file only to the history scan. Repositories
without that file receive the same full scan with no attestations.

## Exact history attestations

History attestations are a narrow migration mechanism for a small number of
reviewed, immutable historical findings that cannot be removed without rewriting
history. They do not disable a rule or exempt a path. Each JSON entry must bind
the exact commit, blob, repository-relative path, rule ID, line number, and the
scanner-generated SHA-256 finding identifier. The identifier binds the matched
line without storing or printing its content.

The attestation document uses schema version `1` and an `attestations` array.
Generate the candidate metadata from a redacted history report, independently
review the referenced Git objects, and copy only the required metadata fields.
Pass the reviewed file through `history-attestations` only for a history scan.

Attestations fail closed when their schema is invalid, fields are missing or
unknown, paths contain wildcard or traversal syntax, entries are duplicated, or
an entry does not match a reported finding. An exact attestation suppresses only
that one finding. Other findings in the same blob remain active, and identical
content introduced by a different commit is reported again. Keep project-specific
attestation documents in the consuming repository, not in this public scanner.

## Active rules

The scanner focuses on high-confidence privacy and secret risks:

- Private key headers, private SSH key names, key files, key stores, and `.ssh/` directories.
- Secret-bearing `.env*` files, except documented example and template variants.
- Staged or committed `.codex/` paths; their contents are not read or reported.
- Common GitHub, Slack, AWS, npm, PyPI, GitLab, Google, Stripe, and SendGrid token shapes.
- Literal credential assignments, bearer credentials, and credential-bearing URLs.
- Local credential files, Git identity values, and literal Git identity commands.
- Home-directory paths, URLs with internal hostnames, and URLs with sensitive query values.
- Local-looking `DEV_ENV_*` assignments. The exact generic WSL drive source
  root `/mnt/<drive-letter>/src` is allowed, but paths below or merely prefixed
  by that root remain findings.
- Executable patterns that expose environments, credentials, sensitive files, diffs, or grep matches.
- `.log` files are scanned for sensitive content; the extension alone is not blocked.

Unsafe-logging rules apply to executable and configuration content in the current tree. History scans retain rules for persistent secrets, credentials, private paths, and private URLs without forcing rewrites for obsolete behavioral patterns.

The `private-network-url` rule flags internal hostnames, but a numeric IPv4 or IPv6 URL host alone does not produce a finding, including private network addresses. This exception applies only to the numeric host itself: embedded credentials, sensitive query values, and other sensitive URL content remain subject to the existing content rules in current, index, and history modes. HTTP(S) path segments with explicit literal credential assignments are checked using the existing credential-key and placeholder rules. Path segments are percent-decoded once to recognize known token formats; malformed escapes remain literal and recursive decoding is not supported.

Finding-path redaction independently hides recognized token formats, credential assignments, and credential-labelled directories such as `token/<value>/...`, including once-encoded forms. This conservative output protection does not itself create a blocking finding. Ordinary safe paths remain visible. Arbitrary access values without a recognizable format or context cannot reliably be distinguished from resource IDs, hashes, or UUIDs, either in URL content or in filenames. Such values may remain undetected and may appear in finding paths; an allowed URL or an unredacted filename is not proof that it is safe to publish.

The shell output rules distinguish clear file redirects from output that can reach stdout or stderr. They keep ambiguous redirects as findings; a file redirect alone does not establish that its destination is safe. Synthetic credential literals in tests remain findings because test paths and apparent dummy values are not general exemptions. History attestations apply only to exact historical findings and do not suppress current findings.

In Git repositories, current mode scans tracked files plus untracked files that are not excluded by standard Git ignore rules. Tracked files remain in scope even when a later ignore rule matches their path. Non-Git directories retain the regular filesystem walk. Use `include-ignored` only for deliberate audits of local generated or ignored content.

Run `node scripts/privacy-check.js --mode index .` locally before committing to check the staged snapshot. Index mode reads staged paths and Git objects, including explicitly staged ignored files; it does not read unstaged working-tree changes, untracked files, or `git add -N` placeholders. It requires a Git worktree root and a resolved index, and works before the first commit. Use current mode as well when reviewing unstaged changes. The reusable workflow keeps current and history scans: a hosted checkout cannot see a developer's local staging area.

Findings contain only a rule ID, sanitized relative path, optional line number, category, and source mode. Matched content is never printed. JSON reports use the same redacted data, use mode `0600` where supported, and refuse existing symbolic-link targets.

## Local development

Requires Node.js 24 LTS and `actionlint`:

```bash
node --check scripts/privacy-check.js
bash scripts/lint-workflows.sh
npm test
npm run privacy-check
node scripts/privacy-check.js --mode history .
```

The self-check runs on pushes to `main`, pull requests, and manual dispatch. It installs actionlint v1.7.12 from the official release archive, verifies its SHA-256, runs the regression suite, exercises the current Action through `uses: ./`, and scans the history reachable from the checked-out `HEAD`. Dependabot monitors GitHub Actions and npm metadata weekly.

## Download a scanner snapshot

In GitHub Actions, select **Export scanner snapshot**, choose the `main` branch, and enter the full SHA of a commit reachable from `main`. Download the `scanner-snapshot` artifact from the completed run within seven days. It contains `scanner.tar.gz`, the exact SHA in `COMMIT`, and the archive checksum in `SHA256SUMS`. The workflow packages the selected commit without executing its code.

From the downloaded artifact directory, verify the expected commit in `COMMIT` and check the archive before extracting:

```bash
sha256sum -c SHA256SUMS
tar -xzf scanner.tar.gz
```

The archive includes tracked files and excludes Git metadata. Run the extracted `scripts/privacy-check.js` with Node.js against the intended target. History and index scans still require the appropriate Git data in that target.

## Release and rollout

Release only a reviewed `main` commit with a successful self-check. Fixed version tags are convenient references, but security-sensitive consumers should pin the release commit's full SHA and keep the version in an adjacent comment. Never use or move a major-version tag for this Action.

When scanner code changes, use two reviewed steps to avoid self-reference loops:

1. Merge and verify the implementation through local Action tests and the self-check.
2. Update the reusable workflow's internal runtime SHA in a follow-up commit and verify it again.

Test candidate rules read-only across existing consumers before release. Roll out a new public full SHA through small consumer pull requests rather than an automatic global update.

## Scope and limitations

The scanner is a focused privacy guard, not a guarantee that all sensitive data will be detected and not a replacement for secret management, dependency review, malware scanning, GitHub secret scanning, or organization policy. Review findings before publication and keep secrets out of workflow logs and reports.

## License

Released under the MIT License. See [MIT-LICENSE](MIT-LICENSE).
