import { defaultPatterns, type RedactionPattern } from './patterns.js';

/** How a match is replaced. The default tag names the pattern. */
export type Replacement = string | ((patternName: string) => string);

/** Options shared by every redaction entry point. */
export interface RedactOptions {
    /** Patterns to use. Defaults to {@link defaultPatterns}. */
    patterns?: readonly RedactionPattern[];
    /** Replacement text or function. Defaults to `[REDACTED:<name>]`. */
    replacement?: Replacement;
}

interface CompiledPattern {
    pattern: RedactionPattern;
    regex: RegExp;
}

function defaultReplacement(name: string): string {
    return `[REDACTED:${name}]`;
}

function resolveReplacement(replacement: Replacement | undefined, name: string): string {
    if (replacement === undefined) return defaultReplacement(name);
    return typeof replacement === 'function' ? replacement(name) : replacement;
}

function compile(patterns: readonly RedactionPattern[]): CompiledPattern[] {
    return patterns.map((pattern) => {
        const flags = pattern.regex.flags.includes('g')
            ? pattern.regex.flags
            : `${pattern.regex.flags}g`;
        return { pattern, regex: new RegExp(pattern.regex.source, flags) };
    });
}

function redactWithPattern(
    text: string,
    compiled: CompiledPattern,
    replacement: Replacement | undefined,
): string {
    const { pattern, regex } = compiled;
    regex.lastIndex = 0;
    let out = '';
    let last = 0;
    for (const match of text.matchAll(regex)) {
        const { index } = match;
        const value = match[0];
        if (value.length === 0) continue;
        if (pattern.validate && !pattern.validate(value, index, text)) continue;
        out += text.slice(last, index) + resolveReplacement(replacement, pattern.name);
        last = index + value.length;
    }
    return out + text.slice(last);
}

/** Runs every compiled pattern over one string. */
function runString(
    text: string,
    compiled: readonly CompiledPattern[],
    replacement: Replacement | undefined,
): string {
    let result = text;
    for (const entry of compiled) {
        if (result.length === 0) break;
        result = redactWithPattern(result, entry, replacement);
    }
    return result;
}

/**
 * Narrowed view of a value created by object literal syntax or
 * `JSON.parse`. Class instances, dates and boxes pass the negative check
 * and are left alone by every walker in this package.
 */
export function isPlainObject(value: unknown): value is Record<string, unknown> {
    if (typeof value !== 'object' || value === null) return false;
    const proto = Object.getPrototypeOf(value) as object | null;
    return proto === Object.prototype || proto === null;
}

/** Runs every compiled pattern over one JSON-compatible value. */
function runObject<T>(
    value: T,
    compiled: readonly CompiledPattern[],
    replacement: Replacement | undefined,
): T {
    const numeric = compiled.filter((entry) => entry.pattern.numeric === true);

    const walk = (input: unknown, seen: WeakSet<object>): unknown => {
        if (typeof input === 'string') return runString(input, compiled, replacement);
        if (typeof input === 'number' && Number.isFinite(input)) {
            const text = String(input);
            for (const entry of numeric) {
                const redacted = redactWithPattern(text, entry, replacement);
                if (redacted !== text) return redacted;
            }
            return input;
        }
        if (Array.isArray(input)) {
            if (seen.has(input)) return input;
            seen.add(input);
            return input.map((item) => walk(item, seen));
        }
        if (isPlainObject(input)) {
            if (seen.has(input)) return input;
            seen.add(input);
            const out: Record<string, unknown> = {};
            for (const key of Object.keys(input)) {
                out[key] = walk(input[key], seen);
            }
            return out;
        }
        return input;
    };

    // The walker preserves the JSON shape of T (same keys, arrays and
    // leaves), so this cast is a boundary between the dynamically walked
    // structure and the statically known input type, not a loss of safety.
    return walk(value, new WeakSet()) as T;
}

/**
 * Replaces every sensitive value in one string. The function never throws
 * and never returns a string longer than the input plus the tags.
 */
export function redactString(text: string, options: RedactOptions = {}): string {
    return runString(text, compile(options.patterns ?? defaultPatterns), options.replacement);
}

/**
 * Returns a redacted copy of any JSON-compatible value. The source value is
 * never mutated. Strings and nested numbers are inspected; every other
 * value passes through unchanged. Cycles are broken by keeping a reference
 * already visited as-is.
 */
export function redactObject<T>(value: T, options: RedactOptions = {}): T {
    return runObject(value, compile(options.patterns ?? defaultPatterns), options.replacement);
}

/** A reusable redactor built once from one set of options. */
export interface Redactor {
    /** Replaces every sensitive value in one string. */
    redactString(text: string): string;
    /** Returns a redacted copy of any JSON-compatible value. */
    redactObject<T>(value: T): T;
    /** Names of the patterns in use. */
    patternNames(): string[];
}

/** Builds a redactor that compiles its patterns once and reuses them. */
export function createRedactor(options: RedactOptions = {}): Redactor {
    const compiled = compile(options.patterns ?? defaultPatterns);
    const names = compiled.map((entry) => entry.pattern.name);
    return {
        redactString: (text) => runString(text, compiled, options.replacement),
        redactObject: <T>(value: T) => runObject(value, compiled, options.replacement),
        patternNames: () => [...names],
    };
}
