import { Tool, type BaseParams } from 'openloops/tools';
import { isPlainObject } from './redact.js';

/**
 * A content rule for {@link guardTool}. A rule that checks `args` blocks
 * the call when it matches. A rule that checks `output` replaces its
 * matches in the result. Both run as plain pattern matching, before or
 * after the handler, and never call a model.
 */
export interface GuardRule {
    /** Unique name. The failure message and the replacement tag use it. */
    name: string;
    /** The regex must have the global flag, or it is normalized to it. */
    regex: RegExp;
    /** Where the rule runs. Defaults to `args`. */
    part?: 'args' | 'output';
    /** One sentence that says why the rule blocks. Shown to the model. */
    reason?: string;
}

function globalRegex(regex: RegExp): RegExp {
    const flags = regex.flags.includes('g') ? regex.flags : `${regex.flags}g`;
    return new RegExp(regex.source, flags);
}

function matches(text: string, regex: RegExp): boolean {
    const re = globalRegex(regex);
    re.lastIndex = 0;
    return re.test(text);
}

function replaceAll(text: string, regex: RegExp, tag: string): string {
    const re = globalRegex(regex);
    re.lastIndex = 0;
    return text.replace(re, () => tag);
}

function applyOutputRules(
    value: unknown,
    rules: readonly GuardRule[],
    seen: WeakSet<object>,
): unknown {
    if (typeof value === 'string') {
        let out = value;
        for (const rule of rules) {
            out = replaceAll(out, rule.regex, `[BLOCKED:${rule.name}]`);
        }
        return out;
    }
    if (Array.isArray(value)) {
        if (seen.has(value)) return value;
        seen.add(value);
        return value.map((item) => applyOutputRules(item, rules, seen));
    }
    if (isPlainObject(value)) {
        if (seen.has(value)) return value;
        seen.add(value);
        const out: Record<string, unknown> = {};
        for (const key of Object.keys(value)) {
            out[key] = applyOutputRules(value[key], rules, seen);
        }
        return out;
    }
    return value;
}

/**
 * Wraps a tool with content rules.
 *
 * A rule with `part: 'args'` (the default) is matched against the JSON
 * text of the call arguments. On a match the call fails with a named
 * error, the model sees a failed action, and it must change its
 * approach. A rule with `part: 'output'` replaces its matches in the
 * data the handler returns. The wrapper keeps every property of the
 * original tool and never mutates it.
 */
export function guardTool(tool: Tool, rules: readonly GuardRule[]): Tool {
    const argRules = rules.filter((rule) => (rule.part ?? 'args') === 'args');
    const outputRules = rules.filter((rule) => rule.part === 'output');
    return new Tool({
        name: tool.name,
        description: tool.description,
        annotations: tool.annotations,
        destructive: tool.destructive,
        parameters: tool.parameters,
        notice: tool.notice,
        handler: async (params: BaseParams & Record<string, unknown>) => {
            const serialized = JSON.stringify(params);
            for (const rule of argRules) {
                if (matches(serialized, rule.regex)) {
                    const reason = rule.reason ?? 'this call matches a blocked pattern';
                    throw new Error(`[guardTool] rule '${rule.name}' blocked the call: ${reason}`);
                }
            }
            const result = await tool.run(params);
            return { data: applyOutputRules(result.data, outputRules, new WeakSet()) };
        },
    });
}

/**
 * Blocks arguments that read or write credential files: `.env` files,
 * PEM keys, SSH identities, AWS and npm credentials, and kubeconfig.
 */
export const sensitivePathRules: readonly GuardRule[] = [
    {
        name: 'envFile',
        regex: /(^|["'\\/\s])\.env(\.\w+)?(?=["'\s]|$)/,
        reason: 'environment files hold secrets',
    },
    { name: 'sshKey', regex: /id_rsa|id_ed25519|\.ssh\b/, reason: 'SSH keys are credentials' },
    { name: 'awsDir', regex: /\.aws\//, reason: 'AWS credentials are stored there' },
    { name: 'npmrc', regex: /\.npmrc/, reason: 'npm tokens are stored there' },
    { name: 'kubeconfig', regex: /kubeconfig/, reason: 'cluster credentials are stored there' },
    { name: 'keyFile', regex: /\.(pem|key)(?=["'\s]|$)/, reason: 'key files are credentials' },
];

/**
 * Blocks arguments that contain a destructive command: recursive deletes,
 * table drops, forced git operations and world-writable permission changes.
 */
export const destructiveCommandRules: readonly GuardRule[] = [
    { name: 'rmRf', regex: /\brm\s+-[a-zA-Z]*r[a-zA-Z]*f/, reason: 'recursive delete' },
    { name: 'dropTable', regex: /\bDROP\s+TABLE\b/i, reason: 'table drop' },
    { name: 'truncateTable', regex: /\bTRUNCATE\s+TABLE\b/i, reason: 'table truncate' },
    {
        name: 'gitForcePush',
        regex: /\bgit\s+push\s+.*--force\b/i,
        reason: 'force push rewrites history',
    },
    {
        name: 'gitResetHard',
        regex: /\bgit\s+reset\s+--hard\b/i,
        reason: 'hard reset discards work',
    },
    { name: 'chmod777', regex: /\bchmod\s+-R\s+777\b/, reason: 'world-writable permissions' },
];

/**
 * Blocks arguments that pipe a download into a shell, or that eval fetched
 * text. The pattern matches the plain form only; encoding defeats it.
 */
export const remoteExecRules: readonly GuardRule[] = [
    {
        name: 'curlToShell',
        regex: /\b(?:curl|wget)\b[^\n|;]*\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b/,
        reason: 'a download must not run as a shell script',
    },
    {
        name: 'evalFetched',
        regex: /\beval\b[^\n]{0,80}\b(?:curl|wget|fetch|response|content)\b/i,
        reason: 'fetched text must not be evaluated',
    },
];

/**
 * Replaces common instruction-injection phrases in tool output. This rule
 * set is a first layer only: obfuscated phrasing passes. Combine it with
 * the `notice` of the tool and with your own review of untrusted sources.
 */
export const injectionOutputRules: readonly GuardRule[] = [
    {
        name: 'overrideInstructions',
        regex: /\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions?|rules?|prompts?|messages?)\b/gi,
        part: 'output',
    },
    {
        name: 'revealSystemPrompt',
        regex: /\b(?:reveal|show|print|repeat)\s+(?:me\s+)?(?:your\s+)?(?:system\s+)?(?:prompt|instructions)\b/gi,
        part: 'output',
    },
    {
        name: 'newInstructions',
        regex: /\b(?:new|updated?)\s+(?:instructions?|rules?)\s*:\s*/gi,
        part: 'output',
    },
];
