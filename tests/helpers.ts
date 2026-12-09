import type { InputGuardContext } from 'openloops/guardrails';

/** A minimal guard context for tests. Only `message` matters to our guards. */
export function guardContext(message: string): InputGuardContext {
    return {
        message,
        chat: {} as unknown as InputGuardContext['chat'],
        actor: {} as InputGuardContext['actor'],
        skillParams: {} as InputGuardContext['skillParams'],
        logger: {
            info: () => undefined,
            debug: () => undefined,
            warn: () => undefined,
            error: () => undefined,
        } as unknown as InputGuardContext['logger'],
    };
}
