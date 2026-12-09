/**
 * A pattern that describes one kind of sensitive value.
 *
 * Patterns favor precision over recall: a match that is not certain is
 * rejected by `validate`, so ordinary text stays intact. Use the same
 * pattern data for redaction, for guards and for tool content rules.
 */
export interface RedactionPattern {
    /** Unique name. The replacement tag and the guard reason use it. */
    name: string;
    /** The pattern must have the global flag, or it is normalized to it. */
    regex: RegExp;
    /** Optional extra check. A match that fails it is kept verbatim. */
    validate?: (match: string, offset: number, input: string) => boolean;
    /**
     * True when the pattern can also match the decimal text of a JSON
     * number. Numbers are never inspected in any other way.
     */
    numeric?: boolean;
}

function luhnCheck(digits: string): boolean {
    if (!/^\d+$/.test(digits)) return false;
    let sum = 0;
    let double = false;
    for (let i = digits.length - 1; i >= 0; i--) {
        let d = digits.charCodeAt(i) - 48;
        if (double) {
            d *= 2;
            if (d > 9) d -= 9;
        }
        sum += d;
        double = !double;
    }
    return sum % 10 === 0;
}

function isCardNumber(match: string, _offset: number, _input: string): boolean {
    const digits = match.replace(/\D/g, '');
    return digits.length >= 13 && digits.length <= 19 && luhnCheck(digits);
}

function isStandalonePhoneRun(match: string, offset: number, input: string): boolean {
    const digits = match.replace(/\D/g, '');
    if (digits.length < 9 || digits.length > 15) return false;
    const before = input[offset - 1];
    const after = input[offset + match.length];
    if (before && /[\dA-Za-z]/.test(before)) return false;
    if (after && /[\dA-Za-z_-]/.test(after)) return false;
    const hasSeparator = /[\s().-]/.test(match) || match.startsWith('+');
    return hasSeparator || digits.length === 10;
}

/**
 * The default pattern set. Each entry names one kind of sensitive value
 * and matches it with high precision.
 */
export const defaultPatterns: readonly RedactionPattern[] = [
    {
        name: 'googleApiKey',
        regex: /\bAIza[0-9A-Za-z_-]{35}(?![0-9A-Za-z_-])/g,
    },
    {
        name: 'githubToken',
        regex: /\b(?:gh[pour]_[A-Za-z0-9]{36}\b|ghs_[A-Za-z0-9_.-]{20,}|github_pat_[A-Za-z0-9_]{20,}\b)/g,
    },
    {
        name: 'awsAccessKeyId',
        regex: /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
    },
    {
        name: 'pemPrivateKey',
        regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
    },
    {
        name: 'pemPrivateKeyTruncated',
        regex: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*/g,
    },
    {
        name: 'awsSecretAccessKey',
        regex: /\b(?:aws_secret_access_key|secret_access_key|secretAccessKey)["']?\s*[:=]\s*["']?[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])["']?/gi,
    },
    {
        name: 'slackToken',
        regex: /\b(?:xox[baprsxe](?:\.x(?:app|oxb|oxp))?-[A-Za-z0-9.-]{10,}|xwfp-[A-Za-z0-9.-]{10,}|xapp-[A-Za-z0-9.-]{10,})\b/g,
    },
    {
        name: 'email',
        regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi,
    },
    {
        name: 'creditCard',
        regex: /\b(?:\d[ -]?){12,18}\d\b/g,
        validate: isCardNumber,
        numeric: true,
    },
    {
        name: 'ipv4',
        regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g,
    },
    {
        name: 'phone',
        regex: /(?<!\d)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?)?\d{3,4}[\s.-]?\d{3,4}(?:[\s.-]?\d{2,4})?(?!\d)/g,
        validate: isStandalonePhoneRun,
    },
    {
        name: 'jwt',
        regex: /\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g,
    },
    {
        name: 'apiKey',
        regex: /\b(?:sk|pk|api|key|token)[-_][A-Za-z0-9_-]{12,}\b/gi,
    },
    {
        name: 'bearer',
        regex: /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
    },
] as const;
