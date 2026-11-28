import type { WazuhConfig } from "./config.js";
import { HttpTimeoutError, httpRequest, isTransientNetworkError, type HttpResponse } from "./http.js";
import { extractSafeErrorDetail, safeCaughtErrorMessage, sanitizeErrorMessage } from "./safe-error.js";
import type {
  WazuhApiResponse,
  WazuhPaginatedData,
  WazuhAgent,
  WazuhAgentStats,
  WazuhAlert,
  WazuhRule,
  WazuhDecoder,
  WazuhVersionInfo,
  WazuhTokenData,
  WazuhScaPolicy,
  WazuhScaCheck,
  WazuhOsInfo,
  WazuhPackage,
  WazuhProcess,
  WazuhPort,
  WazuhNetIface,
  WazuhHotfix,
  WazuhHardware,
  WazuhNetaddr,
  WazuhSyscollectorUser,
  WazuhSyscollectorGroup,
  WazuhService,
  WazuhLastScan,
  WazuhRootcheckResult,
  WazuhFimFile,
  WazuhManagerLog,
  WazuhManagerStats,
  WazuhManagerLogSummary,
  WazuhGroup,
  WazuhManagerStatus,
  WazuhManagerInfo,
  WazuhClusterStatus,
  WazuhClusterNode,
  WazuhClusterHealthcheck,
  WazuhAgentsOverview,
} from "./types.js";

export class WazuhClientError extends Error {
  constructor(
    message: string,
    public statusCode?: number
  ) {
    super(message);
    this.name = "WazuhClientError";
  }
}

export class WazuhAuthenticationError extends WazuhClientError {
  constructor(message: string, statusCode?: number) {
    super(message, statusCode);
    this.name = "WazuhAuthenticationError";
  }
}

// Manager API collections the client may read. Every request goes through
// `request()`, which accepts only GET against these top-level paths, so the
// fixed read methods below are the only way to reach the manager.
const READABLE_ENDPOINT_ROOTS: ReadonlySet<string> = new Set([
  "agents",
  "alerts",
  "cluster",
  "decoders",
  "groups",
  "manager",
  "overview",
  "rootcheck",
  "rules",
  "sca",
  "syscheck",
  "syscollector",
]);

function isReadableEndpoint(endpoint: string): boolean {
  if (endpoint === "/") return true;
  if (!endpoint.startsWith("/") || endpoint.includes("?") || endpoint.includes("#")) return false;
  const segments = endpoint.slice(1).split("/");
  // Reject dot segments (raw or percent-encoded) so a path cannot climb out of
  // an allowed collection.
  if (segments.some((segment) => /^(\.|%2e){1,2}$/i.test(segment))) return false;
  return READABLE_ENDPOINT_ROOTS.has(segments[0]);
}

export class WazuhClient {
  private static readonly retryStatuses = new Set([429, 502, 503, 504]);

  private token: string | null = null;
  // Shared by every caller that needs a token at the same time, so a burst of
  // requests (or of 401s) triggers one auth POST instead of one per request.
  private authInFlight: Promise<string> | null = null;
  private readonly baseUrl: string;
  private readonly username: string;
  private readonly password: string;
  private readonly verifySsl: boolean;
  private readonly ca?: string;
  private readonly tlsServername?: string;
  private readonly timeout: number;

  constructor(config: WazuhConfig) {
    this.baseUrl = config.url;
    this.username = config.username;
    this.password = config.password;
    this.verifySsl = config.verifySsl;
    this.ca = config.ca;
    this.tlsServername = config.tlsServername;
    this.timeout = config.timeout;
  }

  private basicCredentials(): string {
    return Buffer.from(`${this.username}:${this.password}`).toString("base64");
  }

  private get errorSecrets(): string[] {
    const basic = this.basicCredentials();
    return [this.username, this.password, this.token ?? "", basic, `Basic ${basic}`];
  }

  private async sleep(ms: number): Promise<void> {
    await new Promise((resolve) => setTimeout(resolve, ms));
  }

  private async send(
    url: string,
    options: {
      method: string;
      headers?: Record<string, string>;
      body?: string;
      retryable?: boolean;
    }
  ): Promise<HttpResponse> {
    const maxAttempts = options.retryable ? 3 : 1;
    let lastError: unknown;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      try {
        const response = await httpRequest(url, {
          method: options.method,
          headers: options.headers,
          body: options.body,
          timeoutMs: this.timeout,
          verifySsl: this.verifySsl,
          ca: this.ca,
          tlsServername: this.tlsServername,
        });
        if (
          attempt < maxAttempts &&
          WazuhClient.retryStatuses.has(response.status)
        ) {
          await this.sleep(100 * attempt);
          continue;
        }
        return response;
      } catch (error) {
        if (error instanceof HttpTimeoutError) {
          throw new WazuhClientError(`Wazuh API timeout after ${this.timeout}ms`);
        }
        lastError = error;
        if (attempt >= maxAttempts || !isTransientNetworkError(error)) {
          throw new WazuhClientError(
            `Wazuh API request failed: ${safeCaughtErrorMessage(error, "network error", this.errorSecrets)}`
          );
        }
        await this.sleep(100 * attempt);
      }
    }

    throw new WazuhClientError(
      `Wazuh API request failed: ${safeCaughtErrorMessage(lastError, "network error", this.errorSecrets)}`
    );
  }

  private pathSegment(value: string): string {
    return encodeURIComponent(value);
  }

  async authenticate(): Promise<string> {
    if (!this.authInFlight) {
      this.authInFlight = this.performAuthenticate().finally(() => {
        this.authInFlight = null;
      });
    }
    return this.authInFlight;
  }

  private async performAuthenticate(): Promise<string> {
    const credentials = this.basicCredentials();

    let response: HttpResponse;
    try {
      response = await this.send(`${this.baseUrl}/security/user/authenticate`, {
        method: "POST",
        headers: {
          Authorization: `Basic ${credentials}`,
          "Content-Type": "application/json",
        },
      });
    } catch (error) {
      if (error instanceof WazuhClientError) {
        if (error.message.includes("timeout")) {
          throw new WazuhClientError(`Wazuh API authentication timeout after ${this.timeout}ms`);
        }
        throw error;
      }
      if (error instanceof Error && error.name === "AbortError") {
        throw new WazuhClientError(`Wazuh API authentication timeout after ${this.timeout}ms`);
      }
      throw error;
    }

    if (!response.ok) {
      throw new WazuhAuthenticationError(
        `Authentication failed: ${response.status} ${sanitizeErrorMessage(response.statusText, this.errorSecrets)}`,
        response.status
      );
    }

    const body = (await response.json()) as WazuhApiResponse<WazuhTokenData>;
    if (!body.data?.token) {
      throw new WazuhAuthenticationError(
        "Authentication response missing token"
      );
    }

    this.token = body.data.token;
    return this.token;
  }

  private async ensureAuthenticated(): Promise<void> {
    if (!this.token) {
      await this.authenticate();
    }
  }

  private async request<T>(
    method: "GET",
    endpoint: string,
    params?: Record<string, string | number>
  ): Promise<T> {
    // Defense in depth: the public surface is fixed read methods, but the
    // verb and path are still checked here so a future caller cannot widen it.
    if (method !== "GET") {
      throw new WazuhClientError("Only GET requests are permitted");
    }
    if (!isReadableEndpoint(endpoint)) {
      throw new WazuhClientError("Endpoint is not permitted");
    }

    await this.ensureAuthenticated();

    const url = new URL(`${this.baseUrl}${endpoint}`);
    if (params) {
      for (const [key, value] of Object.entries(params)) {
        if (value !== undefined && value !== null) {
          url.searchParams.set(key, String(value));
        }
      }
    }

    const usedToken = this.token;
    const headers: Record<string, string> = {
      Authorization: `Bearer ${usedToken}`,
      "Content-Type": "application/json",
    };

    const response = await this.send(url.toString(), {
      method,
      headers,
      retryable: true,
    });

    // Auto-refresh token on 401
    if (response.status === 401) {
      // Only refresh if nobody else already replaced the rejected token;
      // otherwise retry with the fresh one.
      if (this.token === usedToken) this.token = null;
      if (!this.token) await this.authenticate();
      headers.Authorization = `Bearer ${this.token}`;

      const retryResponse = await this.send(url.toString(), {
        method,
        headers,
        retryable: true,
      });

      if (!retryResponse.ok) {
        const detail = extractSafeErrorDetail(await retryResponse.json().catch(() => null), this.errorSecrets);
        throw new WazuhClientError(
          `Request failed after re-auth: ${retryResponse.status} ${sanitizeErrorMessage(retryResponse.statusText, this.errorSecrets)}${detail ? `: ${detail}` : ""}`,
          retryResponse.status
        );
      }

      return (await retryResponse.json()) as T;
    }

    if (!response.ok) {
      const errorBody = await response.json().catch(() => null);
      const detail = extractSafeErrorDetail(errorBody, this.errorSecrets);
      const errorMsg = `${response.status} ${sanitizeErrorMessage(response.statusText, this.errorSecrets)}${detail ? `: ${detail}` : ""}`;
      throw new WazuhClientError(`Request failed: ${errorMsg}`, response.status);
    }

    return (await response.json()) as T;
  }

  private async get<T>(
    endpoint: string,
    params?: Record<string, string | number>
  ): Promise<T> {
    return this.request<T>("GET", endpoint, params);
  }

  // --- Agent methods ---

  async getAgents(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhAgent>>> {
    return this.get("/agents", params);
  }

  async getAgent(
    agentId: string
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhAgent>>> {
    return this.get(`/agents`, { agents_list: agentId });
  }

  async getAgentStats(
    agentId: string
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhAgentStats>>> {
    return this.get(`/agents/${this.pathSegment(agentId)}/stats/agent`);
  }

  async getAgentsOverview(): Promise<WazuhApiResponse<WazuhAgentsOverview>> {
    return this.get("/overview/agents");
  }

  async getOutdatedAgents(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhAgent>>> {
    return this.get("/agents/outdated", params);
  }

  async getAgentsWithoutGroup(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhAgent>>> {
    return this.get("/agents/no_group", params);
  }

  // --- Alert methods ---

  async getAlerts(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhAlert>>> {
    return this.get("/alerts", params);
  }

  // --- Rule methods ---

  async getRules(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhRule>>> {
    return this.get("/rules", params);
  }

  async getRule(
    ruleId: number
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhRule>>> {
    return this.get("/rules", { rule_ids: ruleId });
  }

  // --- Decoder methods ---

  async getDecoders(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhDecoder>>> {
    return this.get("/decoders", params);
  }

  // --- Version method ---

  async getVersion(): Promise<WazuhApiResponse<WazuhVersionInfo>> {
    return this.get("/");
  }

  // --- SCA methods ---

  async getScaPolicies(
    agentId: string
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhScaPolicy>>> {
    return this.get(`/sca/${this.pathSegment(agentId)}`);
  }

  async getScaChecks(
    agentId: string,
    policyId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhScaCheck>>> {
    return this.get(
      `/sca/${this.pathSegment(agentId)}/checks/${this.pathSegment(policyId)}`,
      params
    );
  }

  // --- Syscollector methods ---

  async getAgentOs(
    agentId: string
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhOsInfo>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/os`);
  }

  async getAgentPackages(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhPackage>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/packages`, params);
  }

  async getAgentProcesses(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhProcess>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/processes`, params);
  }

  async getAgentPorts(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhPort>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/ports`, params);
  }

  async getAgentNetwork(
    agentId: string
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhNetIface>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/netiface`);
  }

  async getAgentHotfixes(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhHotfix>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/hotfixes`, params);
  }

  async getAgentHardware(
    agentId: string
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhHardware>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/hardware`);
  }

  async getAgentNetaddr(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhNetaddr>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/netaddr`, params);
  }

  async getAgentUsers(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhSyscollectorUser>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/users`, params);
  }

  async getAgentGroups(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhSyscollectorGroup>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/groups`, params);
  }

  async getAgentServices(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhService>>> {
    return this.get(`/syscollector/${this.pathSegment(agentId)}/services`, params);
  }

  // --- Rootcheck methods ---

  async getRootcheck(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhRootcheckResult>>> {
    return this.get(`/rootcheck/${this.pathSegment(agentId)}`, params);
  }

  async getRootcheckLastScan(
    agentId: string
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhLastScan>>> {
    return this.get(`/rootcheck/${this.pathSegment(agentId)}/last_scan`);
  }

  // --- Syscheck / FIM methods ---

  async getFimFiles(
    agentId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhFimFile>>> {
    return this.get(`/syscheck/${this.pathSegment(agentId)}`, params);
  }

  async getFimLastScan(
    agentId: string
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhLastScan>>> {
    return this.get(`/syscheck/${this.pathSegment(agentId)}/last_scan`);
  }

  // --- Manager methods ---

  async getManagerLogs(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhManagerLog>>> {
    return this.get("/manager/logs", params);
  }

  async getManagerStatsAnalysisd(): Promise<
    WazuhApiResponse<WazuhPaginatedData<WazuhManagerStats>>
  > {
    return this.get("/manager/stats/analysisd");
  }

  async getManagerStatsRemoted(): Promise<
    WazuhApiResponse<WazuhPaginatedData<WazuhManagerStats>>
  > {
    return this.get("/manager/stats/remoted");
  }

  async getManagerLogSummary(): Promise<
    WazuhApiResponse<WazuhPaginatedData<WazuhManagerLogSummary>>
  > {
    return this.get("/manager/logs/summary");
  }

  async getManagerConfig(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<Record<string, unknown>>> {
    return this.get("/manager/configuration", params);
  }

  async getManagerStatus(): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhManagerStatus>>> {
    return this.get("/manager/status");
  }

  async getManagerInfo(): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhManagerInfo>>> {
    return this.get("/manager/info");
  }

  async getClusterStatus(): Promise<WazuhApiResponse<WazuhClusterStatus>> {
    return this.get("/cluster/status");
  }

  async getClusterNodes(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhClusterNode>>> {
    return this.get("/cluster/nodes", params);
  }

  async getClusterHealthcheck(): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhClusterHealthcheck>>> {
    return this.get("/cluster/healthcheck");
  }

  // --- Group methods ---

  async getGroups(
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhGroup>>> {
    return this.get("/groups", params);
  }

  async getGroupAgents(
    groupId: string,
    params: Record<string, string | number> = {}
  ): Promise<WazuhApiResponse<WazuhPaginatedData<WazuhAgent>>> {
    return this.get(`/groups/${this.pathSegment(groupId)}/agents`, params);
  }
}
