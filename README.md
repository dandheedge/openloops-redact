# openloops-redact

PII, secret and injection protection for [openloops](https://github.com/jbarcosdev/openloops) agents.

[![npm version](https://img.shields.io/npm/v/openloops-redact)](https://www.npmjs.com/package/openloops-redact)
[![CI](https://github.com/dandheedge/openloops-redact/actions/workflows/ci.yml/badge.svg)](https://github.com/dandheedge/openloops-redact/actions/workflows/ci.yml)
[![Provenance](https://img.shields.io/npm/package/provenance/openloops-redact)](https://www.npmjs.com/package/openloops-redact)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow)](https://opensource.org/licenses/MIT)
[![Node](https://img.shields.io/badge/node-%3E%3D22-green)](./package.json)

## The problem

`openloops` ships three input guards: `blockCode`, `blockEmail` and `blockCard`. Each guard blocks the whole message. The guard cannot remove one value and let the rest pass.

Tool outputs get less protection. A web page or a third-party server returns text, and the text reaches the model with only a `notice` string attached. The text can carry an email address, an API key, or a phrase that tells the agent to ignore its instructions.

This package adds three things:

1. **Redaction.** Sensitive values are replaced with named tags. The rest of the text passes.
2. **More block guards.** Five guards for credentials, tokens, phone numbers, IP addresses and private keys.
3. **Content rules for tools.** Rules that block dangerous arguments before the handler runs, and rules that neutralize injection phrases in outputs.

## Install

```bash
npm install openloops-redact
```

`openloops` is a peer dependency. Bring your own copy:

```bash
npm install openloops nanosaas
```

## Quick start

Block a message that contains a credential:

```ts
import { Agent } from 'openloops/core';
import { AgiLoop } from 'openloops/loops';
import { blockSecret } from 'openloops-redact';

const agent = new Agent({ loop: new AgiLoop(), guards: [blockSecret] });
```

Wrap a tool so its output is redacted before the model sees it:

```ts
import { fetchUrlTool } from 'openloops/tools';
import { redactTool } from 'openloops-redact';

agent.addTool(redactTool(fetchUrlTool));
```

Wrap a shell tool so dangerous arguments never run:

```ts
import { guardTool, destructiveCommandRules } from 'openloops-redact';

agent.addTool(guardTool(runCommandTool, destructiveCommandRules));
```

Run the demos to see all three work:

```bash
npm run demo    # no MongoDB, no API key
npm run agent   # a real agent; see .env.example
```

## Patterns

All detection uses one pattern list. Every entry has a name, a regex, and an optional `validate` check. Patterns favor precision over recall: a match that is not certain is kept verbatim, so order numbers and version strings stay intact.

| Name                     | Matches                               | Example                       |
| ------------------------ | ------------------------------------- | ----------------------------- |
| `googleApiKey`           | Google API key                        | `AIzaSyD...`                  |
| `githubToken`            | GitHub token                          | `ghp_...`, `github_pat_...`   |
| `awsAccessKeyId`         | AWS access key id                     | `AKIA...`                     |
| `awsSecretAccessKey`     | AWS secret key assignment             | `aws_secret_access_key = ...` |
| `pemPrivateKey`          | Complete PEM private key block        | `-----BEGIN ... KEY-----`     |
| `pemPrivateKeyTruncated` | PEM block without an end marker       | `-----BEGIN ... KEY-----`     |
| `slackToken`             | Slack token                           | `xoxb-...`                    |
| `email`                  | Email address                         | `john@example.com`            |
| `creditCard`             | 13–19 digits that pass the Luhn check | `4111 1111 1111 1111`         |
| `ipv4`                   | IPv4 address                          | `192.168.1.24`                |
| `phone`                  | Phone number with separators          | `+1 (555) 123-4567`           |
| `jwt`                    | JSON Web Token                        | `eyJhbGciOi...`               |
| `apiKey`                 | Prefixed API key                      | `sk-...`, `api_...`           |
| `bearer`                 | Bearer credential                     | `Bearer ...`                  |

Use the list anywhere you need it:

```ts
import { defaultPatterns } from 'openloops-redact';
```

## API

### Redaction

```ts
import { redactString, redactObject, createRedactor } from 'openloops-redact';

redactString('mail john@example.com now');
// 'mail [REDACTED:email] now'

redactObject({ contact: { email: 'john@example.com' }, status: 200 });
// { contact: { email: '[REDACTED:email]' }, status: 200 }

const redactor = createRedactor({ replacement: 'XXX' });
redactor.redactString('mail john@example.com now'); // 'mail XXX now'
```

- `redactString(text, options?)` replaces every match in one string.
- `redactObject(value, options?)` returns a redacted copy of any JSON value. It walks objects, arrays, strings and numbers. It never mutates the source.
- `createRedactor(options?)` compiles the patterns once and reuses them.

Options:

- `patterns` — the patterns to use. Defaults to `defaultPatterns`.
- `replacement` — a string or a function of the pattern name. Defaults to `[REDACTED:<name>]`.

### Guards

```ts
import { blockSecret, blockJwt, blockPhone, blockIp, blockPrivateKey } from 'openloops-redact';
```

| Guard             | Blocks a message that contains                     |
| ----------------- | -------------------------------------------------- |
| `blockSecret`     | An API key, an access token or a bearer credential |
| `blockJwt`        | A JSON Web Token                                   |
| `blockPhone`      | A phone number                                     |
| `blockIp`         | An IPv4 address                                    |
| `blockPrivateKey` | A PEM private key block                            |

Each guard is a plain `openloops` `Guard`. The reason names the pattern that hit, so the trace shows `blocked: githubToken`. Use `withReply` to change the reply text:

```ts
agent.addGuard(blockPhone.withReply('Never send phone numbers in this chat.'));
```

`openloops` already ships `blockEmail` and `blockCard`, so this package does not repeat them.

### `redactTool`

```ts
import { redactTool } from 'openloops-redact';

const safeFetch = redactTool(fetchUrlTool);
```

The wrapper returns a new `Tool`. It keeps the name, the description, the parameters, the `destructive` flag and the `notice` of the original, so the model sees no difference. It redacts:

1. the `data` the handler returns, and
2. the message of any error the handler throws. Failed requests often echo the API key.

It never mutates the original tool. Pass options to narrow the patterns or change the tag:

```ts
const safeFetch = redactTool(fetchUrlTool, {
    patterns: defaultPatterns.filter((p) => p.name === 'email'),
});
```

### `guardTool`

```ts
import {
    guardTool,
    sensitivePathRules,
    destructiveCommandRules,
    remoteExecRules,
} from 'openloops-redact';

const safeShell = guardTool(runCommandTool, [
    ...sensitivePathRules,
    ...destructiveCommandRules,
    ...remoteExecRules,
]);
```

A rule is plain data:

```ts
interface GuardRule {
    name: string;
    regex: RegExp;
    part?: 'args' | 'output';
    reason?: string;
}
```

- A rule with `part: 'args'` (the default) is matched against the JSON text of the call arguments. On a match the call fails with a named error. The model sees a failed action and must change its approach, the same way an invalid argument fails.
- A rule with `part: 'output'` replaces its matches in the returned data with `[BLOCKED:<name>]`.

Four rule sets ship with the package:

| Rule set                  | Part   | Blocks or replaces                                                                                    |
| ------------------------- | ------ | ----------------------------------------------------------------------------------------------------- |
| `sensitivePathRules`      | args   | Reads and writes of `.env` files, SSH keys, `~/.aws`, `~/.npmrc`, kubeconfig, `.pem` and `.key` files |
| `destructiveCommandRules` | args   | `rm -rf`, `DROP TABLE`, `TRUNCATE TABLE`, `git push --force`, `git reset --hard`, `chmod -R 777`      |
| `remoteExecRules`         | args   | `curl \| sh` pipes, `eval` of fetched text                                                            |
| `injectionOutputRules`    | output | Phrases such as "ignore all previous instructions"                                                    |

Write your own rule for what the default sets do not cover:

```ts
const prodRule = {
    name: 'prodHost',
    regex: /prod-internal\.example\.com/,
    reason: 'production hosts are off limits',
};

agent.addTool(guardTool(sshTool, [prodRule]));
```

The wrappers stack. Redact first, then guard the output:

```ts
agent.addTool(guardTool(redactTool(fetchUrlTool), injectionOutputRules));
```

## What this is not

This package is a first layer, not a security boundary. Read these limits before you rely on it.

1. **Pattern matching is defeatable.** A secret that is split, encoded or paraphrased does not match. An injection phrase that is rewritten does not match either.
2. **Redaction changes text.** A tag can break the content around it, for example inside a URL or a code sample.
3. **The rules run before and after tool handlers, not inside them.** A handler that sends the arguments elsewhere before it returns is not stopped by an args rule. Mark such tools `destructive` so the user confirms first.
4. **Deterministic filters do not judge intent.** They reject known shapes. They do not understand the content. Keep the `notice` on tools that read untrusted sources, and keep human review for actions that matter.

## License

[MIT](./LICENSE)
