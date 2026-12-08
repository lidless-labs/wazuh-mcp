import { describe, expect, it } from "vitest";
import { redactSensitiveConfig } from "../src/tools/redaction.js";

const REDACTED = "[REDACTED]";

describe("redactSensitiveConfig", () => {
  it("redacts integration hook_url values", () => {
    const config = {
      integration: [
        {
          name: "slack",
          hook_url: "https://hooks.example.invalid/services/T000/B000/PLACEHOLDER",
          level: "10",
        },
        { name: "shuffle", hook_url: "https://shuffle.example.invalid/api/v1/hooks/hook_PLACEHOLDER" },
      ],
    };
    const result = redactSensitiveConfig(config) as { integration: Array<Record<string, unknown>> };

    expect(result.integration[0].hook_url).toBe(REDACTED);
    expect(result.integration[1].hook_url).toBe(REDACTED);
    expect(result.integration[0].name).toBe("slack");
    expect(result.integration[0].level).toBe("10");
    expect(JSON.stringify(result)).not.toContain("PLACEHOLDER");
  });

  it("redacts webhook keys regardless of case or separator", () => {
    const result = redactSensitiveConfig({ WebHook: "https://x.example.invalid/a", webhook_url: "b" });
    expect(result).toEqual({ WebHook: REDACTED, webhook_url: REDACTED });
  });

  it("scrubs URL credentials and secret query parameters inside string values", () => {
    const result = redactSensitiveConfig({
      remote: {
        endpoint: "https://svc-user:svc-pass@host.example.invalid/path",
        feed: "https://feed.example.invalid/list?token=abc123&format=json",
      },
    }) as { remote: { endpoint: string; feed: string } };

    expect(result.remote.endpoint).not.toContain("svc-pass");
    expect(result.remote.endpoint).toContain("host.example.invalid/path");
    expect(result.remote.feed).not.toContain("abc123");
    expect(result.remote.feed).toContain("format=json");
  });

  it("scrubs credential flags in command lines", () => {
    const result = redactSensitiveConfig({
      wodle: {
        command: "/opt/check.sh --user admin --password hunter2 --verbose",
        alt: "/opt/check.sh --api-key=abcdef12345 --verbose",
      },
    }) as { wodle: { command: string; alt: string } };

    expect(result.wodle.command).not.toContain("hunter2");
    expect(result.wodle.command).toContain("--verbose");
    expect(result.wodle.alt).not.toContain("abcdef12345");
    expect(result.wodle.alt).toContain("--verbose");
  });

  it("scrubs other URL schemes, token-only userinfo, extra secret parameters and bearer values", () => {
    const result = redactSensitiveConfig({
      a: "amqp://u:SEKRET1@mq.example.invalid/vhost",
      b: "https://ghp_SEKRET2@git.example.invalid/x",
      c: "https://api.example.invalid/v1?access_token=SEKRET3&sig=SEKRET4&page=2",
      d: "curl -H 'Authorization: Bearer SEKRET5abcdefghijklmnop' https://x.example.invalid",
      e: "tool -p SEKRET6 --run",
    }) as Record<string, string>;
    const text = JSON.stringify(result);
    for (const leaked of ["SEKRET1", "SEKRET2", "SEKRET3", "SEKRET4", "SEKRET5", "SEKRET6"]) {
      expect(text).not.toContain(leaked);
    }
    expect(result.c).toContain("page=2");
    expect(result.e).toContain("--run");
  });

  it("does not match credential flags inside hyphenated words", () => {
    const result = redactSensitiveConfig({ note: "use-token rotation, no-pass through mode" });
    expect(result).toEqual({ note: "use-token rotation, no-pass through mode" });
  });

  it("leaves ordinary values untouched", () => {
    const config = {
      global: { email_notification: "yes", note: "basic setup, no bearer tokens here" },
      ports: [1514, 1515],
      enabled: true,
      empty: null,
    };
    const result = redactSensitiveConfig(config) as Record<string, unknown>;
    expect((result.global as Record<string, string>).email_notification).toBe("yes");
    expect((result.global as Record<string, string>).note).toBe("basic setup, no bearer tokens here");
    expect(result.ports).toEqual([1514, 1515]);
    expect(result.enabled).toBe(true);
    expect(result.empty).toBeNull();
  });
});
