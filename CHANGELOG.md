# Changelog

All notable changes to CairnVault are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html). Before
1.0, minor versions may contain breaking changes. They are marked
**Breaking** below.

## [Unreleased]

### Added

- The library: `Store` and `Identity`. Secrets are encrypted on the client;
  the bucket only holds ciphertext and signed events, and every client
  enforces the access rules when it replays the log.
- Users are Ed25519 keys. Store admins manage users, vault owners manage
  members. Vault keys are wrapped per member and replaced on removal.
- The `cairnvault` command: keys, stores, users, vaults, entries, the
  recovery kit, passphrase change, bucket restore and relocation.
- The desktop window, `cairnvault-desktop` (the `desktop` extra): browse,
  search, copy and edit entries, manage users and vault members.

[Unreleased]: https://github.com/Quadratic-Labs/cairn-vault/commits/main
