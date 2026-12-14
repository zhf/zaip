# Security policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately. On the project's GitHub page, open **Security** and select **Report a vulnerability**. If that option is unavailable, open a public issue asking for a private security contact. Keep the technical details private until you have a secure channel.

In the private report, include the following if available.

- The output of `zaip --version`, the commit if built from source, and your operating system and architecture.
- The command, expected behavior, observed behavior and potential impact.
- Minimal reproduction steps using synthetic data. Describe how to generate any required keys locally.

Never send passphrases, private identities, customer archives or sensitive query output. Redact filenames, logs and local paths before sharing them. Please coordinate disclosure with the maintainers.

## Supported versions

zaip is experimental. Security fixes target the default branch and the latest release. Older versions have no guaranteed backports.

## Working with untrusted archives

Encrypted queries authenticate only the chunks they access. Use `zaip test` with the appropriate credentials to verify an entire archive. Keep private keys outside input directories and extract under a trusted parent. Query limits apply after the ZIP directory is loaded, so restrict process memory when opening untrusted archives.

See the [security boundaries](docs/ARCHITECTURE.md#boundaries-to-keep-visible) for implementation details.
