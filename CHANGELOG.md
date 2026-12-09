# Changelog

## 0.1.1

- Fixed: `guardTool` output rules copied class instances into plain records, losing data, and hung on cyclic output. They now walk plain objects and arrays only, with cycle protection.
- Fixed: `createRedactor` recompiled its patterns on every call. It now compiles once and reuses the compiled set, including for nested strings in `redactObject`.
- First release published from GitHub Actions with npm provenance.

## 0.1.0

First release.

- 14 redaction patterns: credentials, tokens, keys, email, phone, IPv4, credit card, JWT, bearer.
- `redactString`, `redactObject`, `createRedactor`.
- Input guards: `blockSecret`, `blockJwt`, `blockPhone`, `blockIp`, `blockPrivateKey`.
- `redactTool`: wraps a tool and redacts its output data and its error messages.
- `guardTool`: wraps a tool with content rules for arguments and outputs.
- Rule sets: `sensitivePathRules`, `destructiveCommandRules`, `remoteExecRules`, `injectionOutputRules`.
