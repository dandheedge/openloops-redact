import { Guard } from 'openloops/guardrails';
import { defaultPatterns, type RedactionPattern } from './patterns.js';

interface PatternHit {
    name: string;
    match: string;
}

function findHit(text: string, patterns: readonly RedactionPattern[]): PatternHit | undefined {
    for (const pattern of patterns) {
        const flags = pattern.regex.flags.includes('g')
            ? pattern.regex.flags
            : `${pattern.regex.flags}g`;
        const regex = new RegExp(pattern.regex.source, flags);
        for (const match of text.matchAll(regex)) {
            const value = match[0];
            if (value.length === 0) continue;
            if (pattern.validate && !pattern.validate(value, match.index, text)) continue;
            return { name: pattern.name, match: value };
        }
    }
    return undefined;
}

function byName(...names: string[]): readonly RedactionPattern[] {
    const picked: RedactionPattern[] = [];
    const missing: string[] = [];
    for (const name of names) {
        const found = defaultPatterns.find((pattern) => pattern.name === name);
        if (found) picked.push(found);
        else missing.push(name);
    }
    if (missing.length > 0) {
        throw new Error(`[openloops-redact] unknown pattern names: ${missing.join(', ')}`);
    }
    return picked;
}

function blockGuard(props: {
    name: string;
    description: string;
    reply: string;
    patterns: readonly RedactionPattern[];
}): Guard {
    return new Guard({
        name: props.name,
        description: props.description,
        type: 'input',
        reply: props.reply,
        handler: ({ message }) => {
            const hit = findHit(message, props.patterns);
            if (hit) {
                return { passed: false, reason: `blocked: ${hit.name}` };
            }
            return { passed: true };
        },
    });
}

/** Blocks a message that contains a credential: an API key, an access token or a private key. */
export const blockSecret: Guard = blockGuard({
    name: 'block_secret',
    description: 'Blocks messages that contain credentials such as API keys and access tokens',
    reply: 'Your message contains a secret key. Remove the key and send the message again.',
    patterns: byName(
        'googleApiKey',
        'githubToken',
        'awsAccessKeyId',
        'awsSecretAccessKey',
        'slackToken',
        'apiKey',
        'bearer',
    ),
});

/** Blocks a message that contains a JSON Web Token. */
export const blockJwt: Guard = blockGuard({
    name: 'block_jwt',
    description: 'Blocks messages that contain a JSON Web Token',
    reply: 'Your message contains a login token. Remove the token and send the message again.',
    patterns: byName('jwt'),
});

/** Blocks a message that contains a phone number. */
export const blockPhone: Guard = blockGuard({
    name: 'block_phone',
    description: 'Blocks messages that contain a phone number',
    reply: 'Your message contains a phone number. Remove the number and send the message again.',
    patterns: byName('phone'),
});

/** Blocks a message that contains an IPv4 address. */
export const blockIp: Guard = blockGuard({
    name: 'block_ip',
    description: 'Blocks messages that contain an IPv4 address',
    reply: 'Your message contains an IP address. Remove the address and send the message again.',
    patterns: byName('ipv4'),
});

/** Blocks a message that contains a PEM private key block. */
export const blockPrivateKey: Guard = blockGuard({
    name: 'block_private_key',
    description: 'Blocks messages that contain a PEM private key',
    reply: 'Your message contains a private key. Remove the key and send the message again.',
    patterns: byName('pemPrivateKey', 'pemPrivateKeyTruncated'),
});
