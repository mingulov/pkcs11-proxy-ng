# Contributing

- Set up tools and run the local checks described in
  [doc/development.md](doc/development.md).
- Follow the [contributor rules](AGENTS.md). They apply to people and to
  automation, and cover PKCS#11 semantics, FFI safety, and testing.
- Before reporting a behavior difference, run the same operation directly
  against the provider. If the difference is there too, report it to the
  provider; see the
  [triage rules](doc/release/parity-validation.md#triage-of-mismatches).
- Report security problems as described in [SECURITY.md](SECURITY.md), not in a
  public issue.
- A Dependabot update of `actions/attest`, `rust-lang/crates-io-auth-action` or
  `egor-tensin/vs-shell` fails the script tests, which repeat the exact commit
  SHA. Review the new commit, then change the pin in `tests/scripts/` in the
  same pull request.

Contributions are accepted under the repository's license,
Apache-2.0 OR MIT.
