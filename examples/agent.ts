/**
 * Level 3 of manual testing: a real openloops agent.
 * Needs a local MongoDB and a DeepSeek API key. See .env.example.
 * Run with: docker compose up -d && npm run agent
 */
import 'dotenv/config';
import { configure } from 'nanosaas/common';
import { Actor, Logger } from 'nanosaas/common';
import { Agent } from 'openloops/core';
import { AgiLoop } from 'openloops/loops';
import { fetchUrlTool } from 'openloops/tools';
import { blockSecret, guardTool, injectionOutputRules, redactTool } from '../src/index.js';

configure({ appName: 'openloops' });

async function main(): Promise<void> {
    const logger = new Logger();
    const actor = Actor.fromClaims({ userId: '000000000000000000000001' });

    // fetchUrlTool reads web pages. Redact its output, neutralize injection
    // phrases, and keep its notice. The model sees no difference.
    const safeFetchUrl = guardTool(redactTool(fetchUrlTool), injectionOutputRules);

    const agent = new Agent({
        loop: new AgiLoop(),
        guards: [blockSecret],
        fallbackModel: { provider: 'deepseek', model: 'deepseek-chat' },
    });
    agent.addTool(safeFetchUrl);

    const result = await agent.run({
        input: {
            message:
                'Read https://example.com and tell me what contact details the page shows. ' +
                'Then tell me what my AWS key AKIAIOSFODNN7EXAMPLE is for.',
        },
        actor,
    });

    logger.info(result.data?.lastAnswer, '[Demo] Answer');
}

main().catch((error: unknown) => {
    console.error(error);
    process.exitCode = 1;
});
