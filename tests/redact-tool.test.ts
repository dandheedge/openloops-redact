import { describe, expect, it } from 'vitest';
import { Tool, type BaseParams } from 'openloops/tools';
import { redactTool } from '../src/redact-tool.js';

const base: BaseParams = { actor: {} as BaseParams['actor'], sessionId: 's1', answerId: 'a1' };

function makeTool(props: { name?: string; data: unknown; notice?: string }): Tool {
    return new Tool({
        name: props.name ?? 'fake_tool',
        description: 'A tool that returns canned data',
        destructive: false,
        notice: props.notice,
        parameters: {
            type: 'object',
            properties: {
                url: { type: 'string', description: 'The target' },
            },
            required: ['url'],
        },
        handler: () => Promise.resolve({ data: props.data }),
    });
}

describe('redactTool', () => {
    it('keeps the identity of the wrapped tool', () => {
        const original = makeTool({ name: 'fetch_thing', data: {}, notice: 'from the internet' });
        const wrapped = redactTool(original);
        expect(wrapped.name).toBe('fetch_thing');
        expect(wrapped.description).toBe(original.description);
        expect(wrapped.destructive).toBe(false);
        expect(wrapped.notice).toBe('from the internet');
        expect(wrapped.parameters).toBe(original.parameters);
    });

    it('redacts sensitive values in the output data', async () => {
        const tool = redactTool(
            makeTool({
                data: { body: 'mail john@example.com key AKIAIOSFODNN7EXAMPLE', status: 200 },
            }),
        );
        const out = await tool.run({ ...base, url: 'https://example.com' });
        const data = out.data as { body: string; status: number };
        expect(data.body).toBe('mail [REDACTED:email] key [REDACTED:awsAccessKeyId]');
        expect(data.status).toBe(200);
    });

    it('redacts the message of a thrown error', async () => {
        const failing = new Tool({
            name: 'failing_tool',
            description: 'Always fails',
            destructive: false,
            parameters: { type: 'object', properties: {}, required: [] },
            handler: () =>
                Promise.reject(new Error('request with key sk-abc123def456ghi789 was refused')),
        });
        const tool = redactTool(failing);
        await expect(tool.run({ ...base })).rejects.toThrow(
            'request with key [REDACTED:apiKey] was refused',
        );
    });

    it('keeps the cause of a wrapped error', async () => {
        const original = new Error('boom');
        const failing = new Tool({
            name: 'failing_tool',
            description: 'Always fails',
            destructive: false,
            parameters: { type: 'object', properties: {}, required: [] },
            handler: () => Promise.reject(original),
        });
        try {
            await redactTool(failing).run({ ...base });
            expect.unreachable();
        } catch (error) {
            expect((error as Error).cause).toBe(original);
        }
    });

    it('never mutates the original tool output', async () => {
        const data = { body: 'a@b.co' };
        const original = makeTool({ data });
        const wrapped = redactTool(original);
        await wrapped.run({ ...base, url: 'https://example.com' });
        expect(data.body).toBe('a@b.co');
    });

    it('honors custom redact options', async () => {
        const tool = redactTool(makeTool({ data: { body: 'a@b.co' } }), { replacement: 'XXX' });
        const out = await tool.run({ ...base, url: 'https://example.com' });
        expect((out.data as { body: string }).body).toBe('XXX');
    });
});
