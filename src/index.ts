export { defaultPatterns, type RedactionPattern } from './patterns.js';
export {
    createRedactor,
    redactObject,
    redactString,
    type RedactOptions,
    type Redactor,
    type Replacement,
} from './redact.js';
export { blockIp, blockJwt, blockPhone, blockPrivateKey, blockSecret } from './guards.js';
export { redactTool } from './redact-tool.js';
export {
    destructiveCommandRules,
    guardTool,
    injectionOutputRules,
    remoteExecRules,
    sensitivePathRules,
    type GuardRule,
} from './guard-tool.js';
