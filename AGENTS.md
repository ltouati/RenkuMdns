# RenkuOS Rust Crate Agent Instructions

## Mandatory Pre-Commit Review Gate

Before creating **any** commit or opening a pull request in this repository, run both strict code review and security review on the diff and resolve all Critical, High, and Medium findings.

## Engineering & Safety Standards

- **TDD & Hypothesis-Driven Debugging:** Follow strict Red-Green-Refactor for new features and behavior changes.
- **Unsafe & FFI Discipline:** Preserve `#![forbid(unsafe_code)]` across all pure-Rust modules.
- **Verification Before Commit:**
  - `cargo test --target x86_64-unknown-linux-gnu`
  - `cargo clippy --target x86_64-unknown-linux-gnu --all-targets -- -D warnings`
  - `cargo build -Z build-std=std,panic_unwind --release --target x86_64-unknown-haiku`
  - `./scripts/build-hpkg.sh`

## Licensing & Commits

- New source and script files must include an `SPDX-License-Identifier: MIT` header.
- Every commit must include a `Signed-off-by:` trailer (`git commit -s`).
