# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project follows [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Milestone M0 (foundations): Cargo workspace (`protocol`, `cli`, `wasm/*`) with a pinned toolchain.
- GitLab CI pipeline (fmt, clippy, test, sqlx check, wasm32 check, Foundry, requirement-ID check).
- Requirement-ID coverage check (`scripts/req-ids.py`).
- sqlx migration workflow and migration test.
- Dockerfile and `compose.yaml` for local PostgreSQL + Core-API.
- README and CONTRIBUTING with build, test and CI instructions.

### Removed

- The `Counter` contract placeholder.
