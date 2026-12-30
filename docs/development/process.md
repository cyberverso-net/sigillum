# Development process

This document describes how work is planned, tracked and delivered. It applies to every contributor, including the maintainer.

## Planning structure

| Level | GitHub feature | Purpose |
| --- | --- | --- |
| Phase | Milestone | A roadmap phase with exit criteria, as in [roadmap.md](../project/roadmap.md) |
| Epic | Issue of type *Epic* | A coherent capability, for example "CAdES baseline creation"; its stories are attached as sub-issues |
| Story | Issue of type *Story* | One user-visible increment that can be implemented, tested and reviewed on its own |
| Task | Issue of type *Task* | Technical work with no direct user-visible effect, for example CI or tooling |
| Bug | Issue of type *Bug* | A defect in released or merged behaviour |

The public project board, *sigillum roadmap*, shows every open item with its status, milestone and area.

## Writing stories

Every story uses the *Story* issue form and contains:

- a user story: "As a … I want … so that …";
- the context and any relevant ADR;
- numbered acceptance criteria, each one testable;
- the normative references (standard and clause) that the implementation must follow;
- a test plan: unit tests, known-answer vectors, differential tests against DSS, fuzz targets where a parser is involved;
- what is explicitly out of scope for the story.

A story should be small enough to be implemented and reviewed in a few days. A larger story is split before it is started.

## Definition of Ready

A story may move to *Ready* when:

- its acceptance criteria are complete and testable;
- its normative references are identified;
- any decision it depends on is recorded in an accepted ADR;
- the issues it depends on are done;
- if it performs elliptic-curve operations on secret values, it names #21 as a dependency in the issue;
- it fits within [scope.md](../project/scope.md).

[ADR-0020](../design/adr/0020-accepted-advisories-der-0-7.md) accepts RUSTSEC-2026-0387 only while no library code performs such operations. Such a story therefore cannot be ready until #21 is done. [ADR-0025](../design/adr/0025-build-phase-1-on-der-0-8.md) ends that acceptance for the library when #21 moves the library crates to the `der` 0.8 generation, and keeps it for `sigillum-testpki` only.

## Workflow

| Status | Meaning |
| --- | --- |
| Backlog | Identified, not yet ready |
| Ready | Meets the Definition of Ready |
| In progress | Being implemented on a branch |
| In review | Pull request open |
| Done | Merged and meets the Definition of Done |

Branches are named `<type>/<issue>-<short-slug>`, for example `story/42-cades-signed-attributes`. Pull requests reference their issue with `Closes #42` and are merged by squash, with a commit message that follows [CONTRIBUTING.md](../../CONTRIBUTING.md).

`.github/CODEOWNERS` names the maintainer as owner of every file. While there is a single maintainer, the ruleset on `main` must not require code-owner review, because the only code owner cannot approve their own pull requests. The other rules on `main` are listed in [CONTRIBUTING.md](../../CONTRIBUTING.md).

## Merging through the merge queue

Every pull request into `main` is merged through the merge queue, by squash. The bypass of the ruleset described in [CONTRIBUTING.md](../../CONTRIBUTING.md) is the only exception. The queue tests each change as it will land on `main`, so a pull request branch need not be updated with `main` before it is merged.

1. The pull request passes its required checks and the code scanning rule, both run on the pull request. The code scanning rule blocks a CodeQL security alert of high or critical severity whose lines are all in the pull request diff.
2. The maintainer adds the pull request to the queue with *Merge when ready*, or with `gh pr merge`. If the checks have not finished, GitHub enables auto-merge and queues the pull request once they pass.
3. The queue creates a merge group on a temporary branch. The merge group combines the latest `main`, the pull requests ahead in the queue and this pull request.
4. The required checks run again on the merge group, through the `merge_group` event.
5. If they pass, GitHub merges the group into `main`. If one fails or times out, the queue removes the pull request, and the pull request timeline gives the reason.

A queued merge does not change the pull request branch. The independent review of that branch therefore stays valid and is not repeated when the pull request is queued, or queued again after removal. A change pushed to the branch is a new state of the pull request, and its review is repeated as for any other update.

The checks "Developer Certificate of Origin" and "Verified commit signatures" read the commits of a pull request. In a merge group they pass without checking its commits, as `.github/workflows/ci.yml` states. The merge group holds commits that the queue creates, not the contributor's commits, and those were already checked on the pull request before it could be queued. The ruleset on `main` still requires a verified signature on every commit that reaches `main`.

Every workflow that reports a required check has the `merge_group` trigger. A check that is not reported for a merge group blocks the queue until the status check timeout. A new required check therefore needs the trigger, and it must not depend on a `paths` filter, before it is added to the ruleset.

## macOS

The jobs "Test (macos-latest)" and "Mobile targets" need a macOS runner, whose capacity on GitHub is limited. They are in `.github/workflows/macos.yml` and run on push to `main` and weekly, not on pull requests or in the merge queue, and they are not required checks (#332). On pull requests and in the merge queue, "Mobile targets (Linux)" checks the iOS and Android targets on an Ubuntu runner, and the Linux and Windows tests run on every pull request and merge group.

Before a merge, the author runs the commands of the Tests gate of [quality-gates.md](quality-gates.md#automated-gates), `cargo test --workspace --all-features --exclude sigillum-oracle` and `cargo test -p sigillum-oracle`, on macOS on the tree of the pull request head, and the pull request states the result. A change that cannot affect macOS, such as one confined to documentation, says so instead, with the reason. A contributor without a macOS machine states it in the pull request, and the run on `main` is then the check. For a Dependabot pull request, which states no such run, the run on `main` is the check. A change to `.github/workflows/macos.yml` is also run on its work branch through manual dispatch (`gh workflow run macos.yml --ref <branch>`), and the pull request names the run. A failure on macOS is therefore found before the merge, or on `main` after it.

The maintainer checks the runs of `main` and the scheduled runs every week. A failed run caused by infrastructure, such as a runner not assigned or a registry or GitHub API error, and followed by a green run of the same workflow, is recorded by the maintainer with its cause and needs no bug. The maintainer opens a bug for a failed run that repeats or has no explanation. This applies to the macOS runs as to any other.

## Definition of Done

A story is done when:

- every acceptance criterion is met and covered by a test;
- all [quality gates](quality-gates.md) pass;
- the change has been reviewed against the review checklist in [quality-gates.md](quality-gates.md);
- documentation, including rustdoc for public items, is updated;
- any significant decision is recorded in an ADR;
- any intentional divergence from DSS is recorded in [divergences.md](../design/divergences.md);
- a changelog fragment is added under `changelog.d/` where one is needed, as described in [changelog.d/README.md](../../changelog.d/README.md).

## Labels

| Label | Use |
| --- | --- |
| `area: pki`, `area: cms`, `area: cades`, `area: pades`, `area: jades`, `area: ffi`, `area: testpki`, `area: oracle`, `area: measurements`, `area: docs`, `area: ci` | The crate or area concerned |
| `priority: high`, `priority: low` | Deviation from normal priority |
| `needs: adr` | A decision must be recorded before work can proceed |
| `needs: discussion` | Scope or approach not yet agreed |
| `blocked` | Waiting on another item, named in the issue |
| `good first issue` | Suitable for a new contributor |

Issue type, milestone and status are not duplicated as labels.

## Releases

Versions follow Semantic Versioning. Before 1.0, minor versions may contain breaking changes, which are listed in the changelog. A release is tagged `vX.Y.Z` from `main` once its milestone's exit criteria, or the subset planned for that release, are met. When a release is prepared, the changelog fragments in `changelog.d/` are compiled into [CHANGELOG.md](../../CHANGELOG.md).

## Dependency updates

Dependabot proposes version updates weekly, as configured in `.github/dependabot.yml`. Its pull requests pass the same checks as any other; for the run on macOS, the run on `main` is the check ([macOS](#macos)).

| Entry | Groups | Review |
| --- | --- | --- |
| `cargo` | `rustcrypto-dalek`, which moves the RustCrypto and dalek crates together within each generation in use, as [ADR-0011](../design/adr/0011-asn1-x509-cms-foundations.md) and [ADR-0025](../design/adr/0025-build-phase-1-on-der-0-8.md) set. `cms`, a development dependency of `sigillum-cms` ([ADR-0034](../design/adr/0034-own-cms-encoding-and-decoding.md), decision 5) pinned to a release candidate, as the comment in its `Cargo.toml` states, and `rsa`, now stable (ADR-0025, rule 2), are outside the group and arrive in pull requests of their own | The normal checks, with `cargo vet` as described in [quality-gates.md](quality-gates.md). For `cms`, also that the tests of `sigillum-cms` that decode its output with `cms` pass without a change to what they expect, and that any change in what `cms` accepts or refuses is examined before the update is merged. For `rsa`, also the full quality gates, the differential tests and the patched versions of RUSTSEC-2023-0071 ([ADR-0020](../design/adr/0020-accepted-advisories-der-0-7.md), rule 5) |
| `maven` | `dss` for the DSS artefacts, and `maven-routine` for the plugins and the other libraries | `dss`: an oracle change, as below. `maven-routine`: the normal checks, and the licence tables in [tools/dss-oracle/README.md](../../tools/dss-oracle/README.md) and [tools/measurements/dss/README.md](../../tools/measurements/dss/README.md) |
| `github-actions` | None | The normal checks |

A DSS update is an oracle change, never a routine update ([ADR-0013](../design/adr/0013-dss-oracle-command-line-tool.md)). Its pull request reruns the whole corpus through the oracle, reviews every changed result against the predictions of `testdata/manifest.toml`, and updates `dss-version` in the header of the manifest. The steps are listed under "Dependency updates" in [tools/dss-oracle/README.md](../../tools/dss-oracle/README.md).

The `maven` entry lists every directory of the repository that holds a `pom.xml`. Dependabot's current implementation makes one pull request per group across all the directories of an entry, so the `dss` group is expected to move every DSS pin in the same pull request. GitHub's documentation does not state this, so any other build that pins DSS must have a test that its pin equals that of `tools/dss-oracle`. The check `.github/scripts/check-dependabot-lists.sh` fails when a `pom.xml` is added without its directory, or when the `maven-routine` group could take a DSS artefact.

## Raising the minimum supported Rust version

The minimum supported Rust version (MSRV) is raised only in a minor release, as stated in [architecture.md](../design/architecture.md). A raise follows these steps:

1. Open an issue that states the reason for the raise and the new version. The remaining steps are made in one pull request.
2. Change `rust-version` in the workspace `Cargo.toml`. The CI job for the minimum supported Rust version reads it from there.
3. Update the version stated in [architecture.md](../design/architecture.md).
4. Update `RUST_MSRV` in `tools/dev-image/versions.env`, which `tools/dev-image/check-versions.sh` compares with `rust-version`. The development image installs that toolchain.
5. Check that every pin of `dtolnay/rust-toolchain` in `.github/workflows/` is the current commit of its `v1` tag, and refresh it if not, keeping the `# v1` comment. A current commit keeps the action's handling of toolchain versions up to date when the CI job switches to the new version. The commit is given by `gh api repos/dtolnay/rust-toolchain/commits/v1 --jq .sha`. Dependabot may propose newer commits of this action at any time, taken from its default branch rather than from the tag.
6. Check that every CI job passes with the new version.
7. Record the raise under *Changed* in a changelog fragment.
