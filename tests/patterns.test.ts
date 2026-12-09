import { describe, expect, it } from 'vitest';
import { defaultPatterns } from '../src/patterns.js';

function hit(text: string, name: string): boolean {
    const pattern = defaultPatterns.find((p) => p.name === name);
    if (!pattern) throw new Error(`unknown pattern ${name}`);
    const flags = pattern.regex.flags.includes('g')
        ? pattern.regex.flags
        : `${pattern.regex.flags}g`;
    const regex = new RegExp(pattern.regex.source, flags);
    for (const match of text.matchAll(regex)) {
        if (!pattern.validate || pattern.validate(match[0], match.index, text)) return true;
    }
    return false;
}

describe('defaultPatterns', () => {
    it('matches a Google API key', () => {
        expect(hit('key = AIzaSyA1234567890abcdefghijklmnopqrstuv', 'googleApiKey')).toBe(true);
    });

    it('rejects a short lookalike of a Google API key', () => {
        expect(hit('key = AIzaSyA123', 'googleApiKey')).toBe(false);
    });

    it('matches a GitHub token', () => {
        expect(hit('token: ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 'githubToken')).toBe(true);
    });

    it('matches an AWS access key id', () => {
        expect(hit('aws AKIAIOSFODNN7EXAMPLE', 'awsAccessKeyId')).toBe(true);
    });

    it('rejects a lookalike AWS key id', () => {
        expect(hit('aws AKIAIOSFODNN7EXAMPL', 'awsAccessKeyId')).toBe(false);
    });

    it('matches an AWS secret access key assignment', () => {
        expect(
            hit(
                'aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
                'awsSecretAccessKey',
            ),
        ).toBe(true);
    });

    it('matches a Slack token', () => {
        expect(hit('SLACK_TOKEN=xoxb-123456789-abcdef', 'slackToken')).toBe(true);
    });

    it('matches an email', () => {
        expect(hit('write to john.doe@example.com now', 'email')).toBe(true);
    });

    it('matches a credit card that passes the Luhn check', () => {
        expect(hit('card 4111 1111 1111 1111 ok', 'creditCard')).toBe(true);
    });

    it('leaves a long order number that fails the Luhn check', () => {
        expect(hit('order 4111111111111112 shipped', 'creditCard')).toBe(false);
    });

    it('matches an IPv4 address', () => {
        expect(hit('host 192.168.1.24 down', 'ipv4')).toBe(true);
    });

    it('matches a phone number with separators', () => {
        expect(hit('call +1 (555) 123-4567 today', 'phone')).toBe(true);
    });

    it('leaves a version number alone', () => {
        expect(hit('version 1.2.3 released', 'phone')).toBe(false);
    });

    it('matches a JWT', () => {
        expect(
            hit(
                'jwt = eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
                'jwt',
            ),
        ).toBe(true);
    });

    it('matches an sk- style API key', () => {
        expect(hit('use sk-abc123def456ghi789 now', 'apiKey')).toBe(true);
    });

    it('matches a PEM private key block', () => {
        const pem =
            '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----';
        expect(hit(pem, 'pemPrivateKey')).toBe(true);
    });

    it('matches a truncated PEM private key', () => {
        const pem = '-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEAtruncated';
        expect(hit(pem, 'pemPrivateKeyTruncated')).toBe(true);
    });
});
