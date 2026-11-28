import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { WazuhIndexerClient, WazuhIndexerError } from "../src/indexer-client.js";
import { httpRequest, type HttpResponse } from "../src/http.js";

vi.mock("../src/http.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../src/http.js")>();
  return {
    ...actual,
    httpRequest: vi.fn(),
  };
});

const requestSpy = vi.mocked(httpRequest);

function mockFetchResponse(body: unknown, status = 200): HttpResponse {
  return {
    ok: status >= 200 && status < 300,
    status,
    statusText: status === 200 ? "OK" : "Error",
    json: () => Promise.resolve(body),
    text: () => Promise.resolve(JSON.stringify(body)),
  };
}

describe("WazuhIndexerClient", () => {
  let client: WazuhIndexerClient;

  beforeEach(() => {
    requestSpy.mockReset();
    client = new WazuhIndexerClient({
      url: "https://indexer.example.com:9200",
      username: "admin",
      password: "secret",
      verifySsl: false,
      timeout: 30000,
    });
  });

  afterEach(() => {
    requestSpy.mockReset();
  });

  describe.each([
    ["timed-out", true, 0],
    ["failed-shard", false, 1],
  ] as const)("%s HTTP 200 search response", (_outcome, timedOut, failed) => {
    const searchCases = [
      ["alert list with a hit", (client: WazuhIndexerClient) => client.getRecentAlerts(10, 0), [
        { _id: "alert-1", _index: "wazuh-alerts-test", _source: { timestamp: "2026-01-01T00:00:00Z" } },
      ]],
      ["single alert lookup with no hits", (client: WazuhIndexerClient) => client.getAlert("alert-1"), []],
      ["vulnerability list with a hit", (client: WazuhIndexerClient) => client.searchVulnerabilities(10, 0), [
        { _id: "vuln-1", _index: "wazuh-states-vulnerabilities-test", _source: { vulnerability: { id: "CVE-2020-14393" } } },
      ]],
    ] as const;

    it.each(searchCases)("rejects the %s", async (_operation, search, hits) => {
      requestSpy.mockResolvedValueOnce(mockFetchResponse({
        took: 15,
        timed_out: timedOut,
        _shards: {
          total: 2,
          successful: 2 - failed,
          skipped: 0,
          failed,
          ...(failed ? { failures: [{ reason: { reason: "synthetic private shard detail" } }] } : {}),
        },
        hits: { total: { value: hits.length, relation: "eq" }, hits },
      }));

      const result = search(client);
      await expect(result).rejects.toBeInstanceOf(WazuhIndexerError);
      await expect(result).rejects.toHaveProperty(
        "message", "Wazuh Indexer returned an incomplete search response"
      );
    });
  });

  it("preserves lower-bound totals for a complete search response", async () => {
    requestSpy.mockResolvedValueOnce(mockFetchResponse({
      took: 15,
      timed_out: false,
      _shards: { total: 2, successful: 2, skipped: 0, failed: 0 },
      hits: { total: { value: 10_000, relation: "gte" }, hits: [] },
    }));

    await expect(client.searchAlerts({ match_all: {} }, 0, 0)).resolves.toEqual({
      alerts: [],
      total: 10_000,
      totalIsLowerBound: true,
    });
  });

  it.each([
    ["searchAlerts", (client: WazuhIndexerClient) => client.searchAlerts({ match_all: {} }, 10, 0)],
    ["getRecentAlerts", (client: WazuhIndexerClient) => client.getRecentAlerts(10, 0)],
    ["fullTextSearch", (client: WazuhIndexerClient) => client.fullTextSearch("test", 10, 0)],
    ["getAlert", (client: WazuhIndexerClient) => client.getAlert("alert-1")],
  ] as const)("keeps the full source by default for direct %s callers", async (_name, search) => {
    requestSpy.mockResolvedValueOnce(mockFetchResponse({
      hits: {
        total: { value: 1, relation: "eq" },
        hits: [{
          _id: "alert-1",
          _index: "wazuh-alerts-test",
          _source: { full_log: "test log", data: { user: "test user" } },
        }],
      },
    }));

    const result = await search(client);
    const alert = result && "alerts" in result ? result.alerts[0] : result;
    expect(alert).toMatchObject({ id: "alert-1", full_log: "test log", data: { user: "test user" } });
    expect(JSON.parse(requestSpy.mock.calls[0][1]!.body!)).not.toHaveProperty("_source");
  });

  it("should sort alert searches by descending timestamp by default", async () => {
    requestSpy.mockResolvedValueOnce(
      mockFetchResponse({ hits: { total: { value: 0, relation: "eq" }, hits: [] } })
    );

    await client.searchAlerts({ match_all: {} }, 10, 0);

    const requestBody = JSON.parse(requestSpy.mock.calls[0][1]?.body as string) as Record<
      string,
      unknown
    >;
    expect(requestBody.sort).toEqual([{ timestamp: { order: "desc" } }]);
    expect(requestBody.track_total_hits).toBe(10000);
    expect(requestBody.timeout).toBe("30s");
  });

  it("should support ascending timestamp sort for recent alerts", async () => {
    requestSpy.mockResolvedValueOnce(
      mockFetchResponse({ hits: { total: { value: 0, relation: "eq" }, hits: [] } })
    );

    await client.getRecentAlerts(10, 0, { sortOrder: "asc" });

    const requestBody = JSON.parse(requestSpy.mock.calls[0][1]?.body as string) as Record<
      string,
      unknown
    >;
    expect(requestBody.sort).toEqual([{ timestamp: { order: "asc" } }]);
  });

  it("should add alert timestamp range filters", async () => {
    requestSpy.mockResolvedValueOnce(
      mockFetchResponse({ hits: { total: { value: 0, relation: "eq" }, hits: [] } })
    );

    await client.getRecentAlerts(10, 0, {
      start_time: "2026-01-01T00:00:00.000Z",
      end_time: "2026-01-02T00:00:00.000Z",
    });

    const requestBody = JSON.parse(requestSpy.mock.calls[0][1]?.body as string) as {
      query: { bool: { must: unknown[] } };
    };
    expect(requestBody.query.bool.must).toContainEqual({
      range: {
        timestamp: {
          gte: "2026-01-01T00:00:00.000Z",
          lte: "2026-01-02T00:00:00.000Z",
        },
      },
    });
  });

  it("aggregates alert terms with a bounded bucket count and required time filters", async () => {
    requestSpy.mockResolvedValueOnce(mockFetchResponse({
      hits: { total: { value: 0, relation: "eq" }, hits: [] },
      aggregations: { results: { buckets: [{ key: "server-1", doc_count: 7 }] } },
    }));

    await client.aggregateAlerts({
      type: "terms",
      field: "agent.name",
      bucketCount: 5,
      filters: {
        level: 7,
        agent_id: "001",
        rule_id: "5710",
        start_time: "2026-01-01T00:00:00.000Z",
        end_time: "2026-01-02T00:00:00.000Z",
      },
    });

    expect(requestSpy.mock.calls[0][0]).toBe("https://indexer.example.com:9200/wazuh-alerts-*/_search");
    expect(JSON.parse(requestSpy.mock.calls[0][1]!.body!)).toEqual({
      size: 0,
      query: {
        bool: {
          must: [
            { range: { "rule.level": { gte: 7 } } },
            { term: { "agent.id": "001" } },
            { term: { "rule.id": "5710" } },
            { range: { timestamp: { gte: "2026-01-01T00:00:00.000Z", lte: "2026-01-02T00:00:00.000Z" } } },
          ],
        },
      },
      track_total_hits: 10_000,
      timeout: "30s",
      aggs: {
        results: {
          terms: { field: "agent.name", size: 5, order: { _count: "desc" } },
        },
      },
    });
  });

  it("counts documents in the final partial date histogram bucket", async () => {
    requestSpy.mockResolvedValueOnce(mockFetchResponse({
      hits: { total: { value: 0, relation: "eq" }, hits: [] },
      aggregations: { results: { buckets: [
        { key: 1767225600000, key_as_string: "2026-01-01T00:00:00.000Z", doc_count: 3 },
        { key: 1767312000000, key_as_string: "2026-01-02T00:00:00.000Z", doc_count: 2 },
      ] } },
    }));

    await expect(client.aggregateAlerts({
      type: "date_histogram",
      interval: "1d",
      bucketCount: 2,
      filters: {
        start_time: "2026-01-01T00:00:00.000Z",
        end_time: "2026-01-02T01:30:00.000Z",
      },
    })).resolves.toEqual({
      buckets: [
        { key: "2026-01-01T00:00:00.000Z", doc_count: 3 },
        { key: "2026-01-02T00:00:00.000Z", doc_count: 2 },
      ],
    });

    expect(requestSpy.mock.calls[0][0]).toBe("https://indexer.example.com:9200/wazuh-alerts-*/_search");
    expect(JSON.parse(requestSpy.mock.calls[0][1]!.body!)).toEqual({
      size: 0,
      query: {
        bool: {
          must: [
            { range: { timestamp: { gte: "2026-01-01T00:00:00.000Z", lte: "2026-01-02T01:30:00.000Z" } } },
          ],
        },
      },
      track_total_hits: 10_000,
      timeout: "30s",
      aggs: {
        results: {
          date_histogram: {
            field: "timestamp",
            fixed_interval: "1d",
            min_doc_count: 0,
            extended_bounds: { min: "2026-01-01T00:00:00.000Z", max: "2026-01-02T01:30:00.000Z" },
          },
        },
      },
    });
  });

  it("rejects aggregation requests that exceed the bucket bounds", async () => {
    await expect(client.aggregateAlerts({
      type: "terms",
      field: "agent.name",
      bucketCount: 51,
      filters: {
        start_time: "2026-01-01T00:00:00.000Z",
        end_time: "2026-01-02T00:00:00.000Z",
      },
    })).rejects.toThrow("bucketCount must be an integer from 1 to 50");

    await expect(client.aggregateAlerts({
      type: "date_histogram",
      interval: "1h",
      bucketCount: 2,
      filters: {
        start_time: "2026-01-01T00:00:00.000Z",
        end_time: "2026-01-01T03:00:00.000Z",
      },
    })).rejects.toThrow("time window needs 4 histogram buckets; bucket_count must be at least 4 (maximum 50)");
    expect(requestSpy).not.toHaveBeenCalled();
  });

  it("should query vulnerability inventory with filters", async () => {
    requestSpy.mockResolvedValueOnce(
      mockFetchResponse({
        hits: {
          total: { value: 1, relation: "eq" },
          hits: [
            {
              _id: "001_package_CVE-2020-14393",
              _index: "wazuh-states-vulnerabilities-test",
              _source: {
                agent: { id: "001", name: "server-1", version: "v4.9.1" },
                package: { name: "perl-DBI", version: "1.627-4.el7", type: "rpm" },
                vulnerability: {
                  id: "CVE-2020-14393",
                  severity: "Low",
                  detected_at: "2024-12-11T00:14:31.360Z",
                  score: { base: 3.6, version: "2.0" },
                },
              },
            },
          ],
        },
      })
    );

    const result = await client.searchVulnerabilities(10, 0, {
      cve_id: "CVE-2020-14393",
      agent_id: "001",
      severity: "Low",
    });

    const requestBody = JSON.parse(requestSpy.mock.calls[0][1]?.body as string) as {
      query: { bool: { must: unknown[] } };
      sort: unknown;
      track_total_hits?: number;
      timeout?: string;
    };
    expect(requestSpy.mock.calls[0][0]).toBe(
      "https://indexer.example.com:9200/wazuh-states-vulnerabilities*/_search"
    );
    expect(requestBody.query.bool.must).toContainEqual({
      term: { "vulnerability.id": "CVE-2020-14393" },
    });
    expect(requestBody.query.bool.must).toContainEqual({ term: { "agent.id": "001" } });
    expect(requestBody.query.bool.must).toContainEqual({
      term: { "vulnerability.severity": "Low" },
    });
    expect(requestBody.track_total_hits).toBe(10000);
    expect(requestBody.timeout).toBe("30s");
    expect(result.total).toBe(1);
    expect(result.vulnerabilities[0].vulnerability?.id).toBe("CVE-2020-14393");
    expect(result.vulnerabilities[0].package?.name).toBe("perl-DBI");
  });

  it("should fetch indexer info for diagnostics", async () => {
    requestSpy.mockResolvedValueOnce(
      mockFetchResponse({ cluster_name: "wazuh-indexer", version: { number: "2.11.0" } })
    );

    const info = await client.getInfo();

    expect(info.cluster_name).toBe("wazuh-indexer");
    expect(requestSpy).toHaveBeenCalledWith(
      "https://indexer.example.com:9200/",
      expect.objectContaining({
        method: "GET",
        timeoutMs: 30000,
        verifySsl: false,
        headers: expect.objectContaining({
          Authorization: expect.stringContaining("Basic "),
        }),
      })
    );
  });

  it("should check index readiness for diagnostics", async () => {
    requestSpy.mockResolvedValueOnce(mockFetchResponse(null));

    const exists = await client.indexExists("wazuh-states-vulnerabilities*");

    expect(exists).toBe(true);
    expect(requestSpy).toHaveBeenCalledWith(
      "https://indexer.example.com:9200/wazuh-states-vulnerabilities*",
      expect.objectContaining({
        method: "HEAD",
        headers: expect.objectContaining({
          Authorization: expect.stringContaining("Basic "),
        }),
      })
    );
  });

  it("should return false when an index is missing", async () => {
    requestSpy.mockResolvedValueOnce(mockFetchResponse(null, 404));

    await expect(client.indexExists("missing-index*")).resolves.toBe(false);
  });

  it("should redact the Basic base64 payload echoed in an upstream error body", async () => {
    const bare = Buffer.from("admin:secret").toString("base64");
    requestSpy.mockResolvedValueOnce(
      mockFetchResponse({ message: `indexer blew up on ${bare} via Basic ${bare}` }, 500)
    );

    const failure = await client
      .searchAlerts({ match_all: {} }, 10, 0)
      .then(
        () => {
          throw new Error("Expected search to fail");
        },
        (error: unknown) => error as Error
      );
    expect(failure.message).not.toContain(bare);
    expect(failure.message).toContain("[REDACTED]");
  });

  it("should retry transient indexer search failures", async () => {
    requestSpy.mockResolvedValueOnce(mockFetchResponse({ error: { type: "busy" } }, 503));
    requestSpy.mockResolvedValueOnce(
      mockFetchResponse({ hits: { total: { value: 0, relation: "eq" }, hits: [] } })
    );

    const result = await client.searchAlerts({ match_all: {} }, 10, 0);

    expect(result.total).toBe(0);
    expect(requestSpy).toHaveBeenCalledTimes(2);
  });
});
