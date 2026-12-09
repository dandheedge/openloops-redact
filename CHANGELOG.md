# Changelog

## 0.1.0

First release.

- 14 redaction patterns: credentials, tokens, keys, email, phone, IPv4, credit card, JWT, bearer.
- `redactString`, `redactObject`, `createRedactor`.
- Input guards: `blockSecret`, `blockJwt`, `blockPhone`, `blockIp`, `blockPrivateKey`.
- `redactTool`: wraps a tool and redacts its output data and its error messages.
- `guardTool`: wraps a tool with content rules for arguments and outputs.
- Rule sets: `sensitivePathRules`, `destructiveCommandRules`, `remoteExecRules`, `injectionOutputRules`.
