import type { InputGuardContext } from 'openloops/guardrails';

/**
 * A minimal guard context for tests. Only `message` matters to our guards.
 * The double casts build stand-ins for final `openloops` classes (`Chat`,
 * `Logger`) that cannot be constructed without a database; the guards in
 * this package never read them, so the stand-ins stay empty.
 */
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
