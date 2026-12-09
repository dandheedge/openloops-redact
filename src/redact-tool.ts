import { Tool, type BaseParams } from 'openloops/tools';
import { redactObject, redactString, type RedactOptions } from './redact.js';

/**
 * Wraps a tool so its output is redacted before the agent sees it.
 *
 * The wrapper keeps the name, the description, the parameters, the
 * destructive flag and the notice of the original tool, so the model
 * cannot tell the difference. It redacts the data the handler returns
 * and the message of any error the handler throws. It never mutates
 * the original tool.
 */
export function redactTool(tool: Tool, options: RedactOptions = {}): Tool {
    return new Tool({
        name: tool.name,
        description: tool.description,
        annotations: tool.annotations,
        destructive: tool.destructive,
        parameters: tool.parameters,
        notice: tool.notice,
        handler: async (params: BaseParams & Record<string, unknown>) => {
            try {
                const result = await tool.run(params);
                return { data: redactObject<unknown>(result.data as unknown, options) };
            } catch (error) {
                const message = error instanceof Error ? error.message : String(error);
                throw new Error(redactString(message, options), { cause: error });
            }
        },
    });
}
