import { safeCaughtErrorMessage } from "../safe-error.js";
import { WazuhClientError } from "../client.js";

export interface ToolErrorResponse {
  [key: string]: unknown;
  content: Array<{ type: "text"; text: string }>;
  isError: true;
}

/**
 * Build a tool error response with the message routed through the
 * safe-error sanitizer. Every tool catch block must use this helper so
 * that errors which bypass the WazuhClientError/WazuhIndexerError
 * wrappers (JSON parse errors with body snippets, URL errors, re-thrown
 * unknowns) never reach the MCP client unsanitized.
 */
export function toolErrorResponse(error: unknown): ToolErrorResponse {
  return {
    content: [
      {
        type: "text" as const,
        text: JSON.stringify({
          error: safeCaughtErrorMessage(error, "Unexpected error"),
        }),
      },
    ],
    isError: true,
  };
}

export function toolEndpointErrorResponse(error: unknown): ToolErrorResponse {
  if (error instanceof WazuhClientError && error.statusCode === 404) {
    return {
      content: [
        {
          type: "text",
          text: JSON.stringify({ error: "This endpoint is not supported by this Wazuh version." }),
        },
      ],
      isError: true,
    };
  }
  return toolErrorResponse(error);
}
