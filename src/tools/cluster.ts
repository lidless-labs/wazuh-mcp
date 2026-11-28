import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { z } from "zod";
import type { WazuhClient } from "../client.js";
import type { WazuhClusterStatus } from "../types.js";
import { registerReadOnlyTool } from "./annotations.js";
import { toolErrorResponse } from "./errors.js";
import { formatToolResponse, paginationMetadata } from "./output.js";
import { limitSchema, offsetSchema } from "./schemas.js";

function isEnabled(value: string | boolean | undefined): boolean {
  return value === true || value === "yes" || value === "true";
}

function clusterUnavailableMessage(status: WazuhClusterStatus): string {
  return isEnabled(status.enabled)
    ? "Wazuh cluster is enabled but not running"
    : "Wazuh cluster is disabled";
}

function redactNodeIps(value: unknown, includeIp: boolean): unknown {
  if (Array.isArray(value)) return value.map((entry) => redactNodeIps(entry, includeIp));
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).flatMap(([key, entry]) =>
        !includeIp && key.toLowerCase() === "ip"
          ? []
          : [[key, redactNodeIps(entry, includeIp)]]
      )
    );
  }
  return value;
}

function clusterUnavailableResult(status: WazuhClusterStatus) {
  return {
    cluster_enabled: isEnabled(status.enabled),
    cluster_running: isEnabled(status.running),
    message: clusterUnavailableMessage(status),
  };
}

export function registerClusterTools(server: McpServer, client: WazuhClient): void {
  registerReadOnlyTool(
    server,
    "get_cluster_status",
    "Get whether the Wazuh cluster is enabled and running. Single-node installations return a clear cluster-disabled result.",
    {},
    async () => {
      try {
        const response = await client.getClusterStatus();
        const status = response.data;
        const result = isEnabled(status.enabled) && isEnabled(status.running)
          ? { cluster_enabled: true, cluster_running: true, status }
          : clusterUnavailableResult(status);
        return { content: [{ type: "text" as const, text: formatToolResponse(result) }] };
      } catch (error) {
        return toolErrorResponse(error);
      }
    }
  );

  registerReadOnlyTool(
    server,
    "get_cluster_nodes",
    "List Wazuh cluster nodes with their synchronization health. Node IP addresses are hidden unless include_ip is true.",
    {
      limit: limitSchema(25),
      offset: offsetSchema,
      include_ip: z.boolean().default(false).describe("Include node IP addresses in the response"),
    },
    async ({ limit, offset, include_ip = false }) => {
      try {
        const statusResponse = await client.getClusterStatus();
        const status = statusResponse.data;
        if (!isEnabled(status.enabled) || !isEnabled(status.running)) {
          return {
            content: [{
              type: "text" as const,
              text: formatToolResponse({
                ...clusterUnavailableResult(status),
                nodes: [],
                healthcheck: [],
                total: 0,
                limit,
                offset,
                pagination: paginationMetadata(0, limit, offset),
              }),
            }],
          };
        }

        const [nodesResponse, healthResponse] = await Promise.all([
          client.getClusterNodes({ limit, offset }),
          client.getClusterHealthcheck(),
        ]);
        const data = nodesResponse.data;
        const nodes = data.affected_items.map((node) => redactNodeIps(node, include_ip));
        return {
          content: [{
            type: "text" as const,
            text: formatToolResponse({
              nodes,
              healthcheck: redactNodeIps(healthResponse.data.affected_items, include_ip),
              total: data.total_affected_items,
              limit,
              offset,
              pagination: paginationMetadata(data.total_affected_items, limit, offset),
            }),
          }],
        };
      } catch (error) {
        return toolErrorResponse(error);
      }
    }
  );
}
