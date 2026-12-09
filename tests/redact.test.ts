import { describe, expect, it } from 'vitest';
import { createRedactor, redactObject, redactString } from '../src/redact.js';
import { defaultPatterns } from '../src/patterns.js';

describe('redactString', () => {
    it('redacts an email with a named tag', () => {
        expect(redactString('mail john@example.com now')).toBe('mail [REDACTED:email] now');
    });

    it('redacts several different patterns in one string', () => {
        const out = redactString(
            'aws AKIAIOSFODNN7EXAMPLE and ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
        );
        expect(out).toContain('[REDACTED:awsAccessKeyId]');
        expect(out).toContain('[REDACTED:githubToken]');
        expect(out).not.toContain('AKIAIOSFODNN7EXAMPLE');
        expect(out).not.toContain('ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ');
    });

    it('leaves clean text untouched', () => {
        const text = 'the meeting starts at ten past three';
        expect(redactString(text)).toBe(text);
    });

    it('keeps a Luhn-failing digit run', () => {
        expect(redactString('order 4111111111111112 shipped')).toBe(
            'order 4111111111111112 shipped',
        );
    });

    it('honors a custom string replacement', () => {
        expect(redactString('a@b.co', { replacement: 'XXX' })).toBe('XXX');
    });

    it('honors a custom function replacement', () => {
        expect(redactString('a@b.co', { replacement: (name) => `<${name}>` })).toBe('<email>');
    });

    it('uses only the patterns given', () => {
        const onlyEmail = defaultPatterns.filter((p) => p.name === 'email');
        const out = redactString('aws AKIAIOSFODNN7EXAMPLE mail a@b.co', { patterns: onlyEmail });
        expect(out).toContain('AKIAIOSFODNN7EXAMPLE');
        expect(out).toContain('[REDACTED:email]');
    });

    it('returns an empty string for an empty string', () => {
        expect(redactString('')).toBe('');
    });
});

describe('redactObject', () => {
    it('redacts strings nested in objects and arrays', () => {
        const input = {
            contact: { email: 'john@example.com' },
            logs: ['token ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789', 'clean line'],
        };
        const out = redactObject(input);
        expect(out.contact.email).toBe('[REDACTED:email]');
        expect(out.logs[0]).toContain('[REDACTED:githubToken]');
        expect(out.logs[0]).not.toContain('ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ');
        expect(out.logs[1]).toBe('clean line');
    });

    it('never mutates the source object', () => {
        const input = { email: 'john@example.com' };
        redactObject(input);
        expect(input.email).toBe('john@example.com');
    });

    it('redacts a card number stored as a JSON number', () => {
        const out = redactObject({ card: 4111111111111111 });
        expect(out.card).not.toBe(4111111111111111);
        expect(String(out.card)).toContain('[REDACTED:creditCard]');
    });

    it('keeps ordinary numbers as numbers', () => {
        expect(redactObject({ count: 42, ratio: 1.5 })).toEqual({ count: 42, ratio: 1.5 });
    });

    it('passes null, booleans and undefined through', () => {
        expect(redactObject({ a: null, b: true, c: undefined })).toEqual({
            a: null,
            b: true,
            c: undefined,
        });
    });

    it('breaks cycles without hanging', () => {
        const input: Record<string, unknown> = { email: 'john@example.com' };
        input.self = input;
        const out = redactObject(input);
        expect(out.email).toBe('[REDACTED:email]');
        expect(out.self).toBe(input);
    });
});

describe('createRedactor', () => {
    it('exposes the pattern names in use', () => {
        const redactor = createRedactor({ patterns: defaultPatterns.slice(0, 2) });
        expect(redactor.patternNames()).toEqual(['googleApiKey', 'githubToken']);
    });

    it('redacts strings and objects with the same options', () => {
        const redactor = createRedactor({ replacement: '***' });
        expect(redactor.redactString('a@b.co')).toBe('***');
        expect(redactor.redactObject({ email: 'a@b.co' })).toEqual({ email: '***' });
    });
});
