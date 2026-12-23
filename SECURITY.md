# Security Policy

## Supported versions

Security fixes go into the latest published `0.x` release only. There are no
backports to earlier versions.

## Reporting a vulnerability

Please do not report vulnerabilities in public issues, pull requests, or
discussions.

Use **Report a vulnerability** on the repository's
[Security tab](https://github.com/mingulov/pkcs11-proxy-ng/security). If that
button is not available, open an issue that asks for a private contact and
contains no technical details.

Include the affected version, the provider and platform, the configuration with
secrets removed, and steps to reproduce. Never send PINs, keys, or production
audit logs.

## Scope

In scope: the shim, daemon, client, CLI, and audit crates, the shipped packages,
and the release pipeline.

These are documented limits, not vulnerabilities:

- Sharing one daemon between mutually untrusted clients. The supported scope is
  [one logical client in one trusted security domain](doc/release/v0.4.0-scope.md).
- Plain TCP without mTLS, which is not a supported deployment.
- Behavior the PKCS#11 provider also shows without the proxy. Report that to
  the provider.
