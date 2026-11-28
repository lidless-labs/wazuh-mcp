import type { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import type { WazuhClient } from "../client.js";
import { registerReadOnlyTool } from "./annotations.js";
import { toolErrorResponse } from "./errors.js";
import { formatToolResponse, includeIpSchema, paginationMetadata } from "./output.js";
import { limitSchema, offsetSchema } from "./schemas.js";

function isEnabled(value: string | boolean | undefined): boolean {
  return value === true || value === "yes" || value === "true";
}

function clusterDisabledResult(status?: { enabled?: string | boolean; running?: string | boolean }) {
  return {
    cluster_enabled: isEnabled(status?.enabled),
    cluster_running: isEnabled(status?.running),
    message: "Wazuh cluster is disabled",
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
        const status = response.data.affected_items[0];
        const result = isEnabled(status?.enabled)
          ? { cluster_enabled: true, cluster_running: isEnabled(status.running), status }
          : clusterDisabledResult(status);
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
      include_ip: includeIpSchema,
    },
    async ({ limit, offset, include_ip = false }) => {
      try {
        const statusResponse = await client.getClusterStatus();
        const status = statusResponse.data.affected_items[0];
        if (!isEnabled(status?.enabled)) {
          return {
            content: [{
              type: "text" as const,
              text: formatToolResponse({
                ...clusterDisabledResult(status),
                nodes: [],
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
        const nodes = data.affected_items.map(({ ip, ...node }) => ({
          ...node,
          ...(include_ip && ip !== undefined ? { ip } : {}),
        }));
        return {
          content: [{
            type: "text" as const,
            text: formatToolResponse({
              nodes,
              healthcheck: healthResponse.data.affected_items,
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
