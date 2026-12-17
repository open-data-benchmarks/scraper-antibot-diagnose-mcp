# Security Policy

- **Zero Runtime Dependencies**: Uses only Node.js built-ins and the Python standard library.
- **No Credential Storage**: Never stores, logs, or transmits API keys, cookies, or environment secrets.
- **Read-Only MCP Tools**: Every tool sets `readOnlyHint: true` and `destructiveHint: false`.
- **Non-Root Container**: The official `Dockerfile` executes strictly as unprivileged `USER node`.

Report security issues to `datasets@open-data-benchmarks.org`.
