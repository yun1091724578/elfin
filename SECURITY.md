# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `elfin` (such as credential leakage, path-confinement bypass, terminal escape injection, or tool-policy bypass), **please do not open a public issue with exploit details**.

Instead, contact the maintainers privately or use GitHub's private vulnerability reporting ("Report a vulnerability" under the repository's **Security** tab) with:

- Affected crate/module and reproduction steps
- Expected vs. actual security boundary behavior
- Any minimal proof-of-concept input or configuration

## Security Architecture & Known Boundaries

- **Fail-closed defaults**: `EnginePluginConfig` defaults to `ApprovalMode::FailClosedWrites`, and `ToolsPluginConfig` defaults to `enable_shell: false`.
- **Credential redaction**: API keys and URL credentials are redacted in `Debug` output, error payloads, and replay tapes (`elfin-ir` / `provider@1`), and sensitive `/settings api_key` commands are excluded from persistent CLI history.
- **Process isolation boundary (`tools@1`)**: `RemoteToolsPlugin` + `elfin-tools-worker` provide fault-domain, resource-limit, and credential isolation, **not** an OS-level security sandbox. Do not rely on workspace path confinement alone against untrusted arbitrary code execution when `enable_shell: true`.
