import { describe, expect, it } from 'vitest';
import { blockIp, blockJwt, blockPhone, blockPrivateKey, blockSecret } from '../src/guards.js';
import { guardContext } from './helpers.js';

describe('blockSecret', () => {
    it('blocks a message with an AWS key', async () => {
        const result = await blockSecret.run(guardContext('deploy with AKIAIOSFODNN7EXAMPLE'));
        expect(result.passed).toBe(false);
        expect(result.reason).toBe('blocked: awsAccessKeyId');
    });

    it('blocks a message with a GitHub token', async () => {
        const result = await blockSecret.run(
            guardContext('use ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'),
        );
        expect(result.passed).toBe(false);
        expect(result.reason).toBe('blocked: githubToken');
    });

    it('passes a clean message', async () => {
        const result = await blockSecret.run(guardContext('deploy the app to production'));
        expect(result.passed).toBe(true);
    });
});

describe('blockJwt', () => {
    it('blocks a message with a JWT', async () => {
        const result = await blockJwt.run(
            guardContext(
                'here eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
            ),
        );
        expect(result.passed).toBe(false);
        expect(result.reason).toBe('blocked: jwt');
    });

    it('passes a clean message', async () => {
        expect((await blockJwt.run(guardContext('login please'))).passed).toBe(true);
    });
});

describe('blockPhone', () => {
    it('blocks a message with a phone number', async () => {
        const result = await blockPhone.run(guardContext('call me at +1 (555) 123-4567'));
        expect(result.passed).toBe(false);
        expect(result.reason).toBe('blocked: phone');
    });

    it('passes a message with a version number', async () => {
        expect((await blockPhone.run(guardContext('we use version 1.2.3'))).passed).toBe(true);
    });
});

describe('blockIp', () => {
    it('blocks a message with an IPv4 address', async () => {
        const result = await blockIp.run(guardContext('the host 10.0.0.5 is down'));
        expect(result.passed).toBe(false);
        expect(result.reason).toBe('blocked: ipv4');
    });

    it('passes a clean message', async () => {
        expect((await blockIp.run(guardContext('the host is down'))).passed).toBe(true);
    });
});

describe('blockPrivateKey', () => {
    it('blocks a message with a PEM key', async () => {
        const result = await blockPrivateKey.run(
            guardContext(
                '-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END RSA PRIVATE KEY-----',
            ),
        );
        expect(result.passed).toBe(false);
        expect(result.reason).toBe('blocked: pemPrivateKey');
    });

    it('passes a message about keys without one', async () => {
        expect((await blockPrivateKey.run(guardContext('rotate the keys this week'))).passed).toBe(
            true,
        );
    });
});
