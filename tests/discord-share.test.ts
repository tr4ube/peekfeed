import { describe, expect, test } from "bun:test";
import {
  formatDiscordShareMessage,
  renderOpenGraphMetaTags,
} from "../src/web/discord.ts";
import { renderGuestUiHtml, renderHostUiHtml } from "../src/web/ui.ts";

describe("formatDiscordShareMessage", () => {
  test("auto mode includes view link, /context.md agent prompt, and redacted truncated goal", () => {
    const longGoal =
      "Refactor payment retry queue with sk-test-DUMMYKEY0123456789ABCDEF and notify dummy.user@example.test about the rollout status across staging workers";
    const msg = formatDiscordShareMessage({
      shareUrl: "https://demo.example.test/",
      goal: longGoal,
      admissionMode: "auto",
    });

    expect(msg).toContain("閲覧: <https://demo.example.test>");
    expect(msg).not.toContain("<https://demo.example.test/>");
    expect(msg).toContain(
      "`この共有セッションを読んで今の作業状況を教えて: https://demo.example.test/context.md`",
    );
    expect(msg).toContain("\\[REDACTED:API\\_KEY\\]");
    expect(msg).not.toContain("sk-test-DUMMYKEY0123456789ABCDEF");
    expect(msg).not.toContain("dummy.user@example.test");

    const quoteLine = msg.split("\n").find((line) => line.startsWith("> "));
    expect(quoteLine).toBeDefined();
    expect(quoteLine!.slice(2).length).toBeLessThanOrEqual(100);
    expect(quoteLine!.endsWith("…")).toBe(true);
  });

  test("auto mode uses explicit contextUrl override and omits quote line when goal is empty", () => {
    const msg = formatDiscordShareMessage({
      shareUrl: "https://demo.example.test",
      contextUrl: "https://demo.example.test/context.md?token=dummy_tok_123",
      goal: "   \n  ",
      admissionMode: "auto",
    });

    expect(msg).not.toContain("\n> ");
    expect(msg).toContain(
      "`この共有セッションを読んで今の作業状況を教えて: https://demo.example.test/context.md?token=dummy_tok_123`",
    );
  });

  test("manual mode omits goal completely and provides knock link plus MCP command", () => {
    const msg = formatDiscordShareMessage({
      shareUrl: "https://manual.example.test/",
      goal: "Top-secret internal architecture migration plan",
      admissionMode: "manual",
    });

    expect(msg).not.toContain("Top-secret internal architecture migration plan");
    expect(msg).not.toContain("\n> ");
    expect(msg).not.toContain("/context.md");
    expect(msg).toContain("https://manual.example.test");
    expect(msg).toContain("`bun run src/cli.ts mcp https://manual.example.test`");
  });
  test("stopped and expired states withhold goal and link in formatDiscordShareMessage", () => {
    for (const state of ["stopped", "expired"] as const) {
      const msg = formatDiscordShareMessage({
        shareUrl: "https://demo.example.test",
        goal: "Private goal that must not leak after end",
        admissionMode: "auto",
        state,
      });
      expect(msg).not.toContain("Private goal");
      expect(msg).not.toContain("https://demo.example.test");
      expect(msg).toContain("終了");
    }
  });

  test("scrubs explicit YAML mapping secrets completely before collapsing whitespace in Discord and OG output", () => {
    const payloads = [
      "? password\n: dummy marker",
      "? password\r\n: dummy marker",
      '  ? "password"\n  : dummy marker',
      "? 'api_key'\n: dummy marker",
      "?\n  secret\n: dummy marker",
      "? token # comment\n# blank next\n\n: dummy marker",
      "? password\n: |\n  dummy\n  marker",
      '? password\n: "dummy\n  marker"',
      "? password\n: 'dummy\n  marker'",
      "? private_key\n  : dummy marker",
      "{? password\n: dummy marker}",
      '? "pass\\U00000077ord"\n: dummy marker',
      '"pass\\U00000077ord": dummy marker',
      "? password # token=dummycomment\n: dummy marker",
      "? password\n# api_key=dummycomment\n: dummy marker",
    ];

    for (const payload of payloads) {
      const msg = formatDiscordShareMessage({
        shareUrl: "https://demo.example.test",
        goal: payload,
        admissionMode: "auto",
      });
      expect(msg, payload).not.toContain("dummy");
      expect(msg, payload).not.toContain("marker");
      expect(msg, payload).not.toContain("dummycomment");
      expect(msg, payload).toContain("\\[REDACTED:SECRET\\]");

      const og = renderOpenGraphMetaTags({
        shareUrl: "https://demo.example.test",
        title: payload,
        goal: payload,
        admissionMode: "auto",
        state: "active",
      });
      expect(og, payload).not.toContain("dummy");
      expect(og, payload).not.toContain("marker");
      expect(og, payload).not.toContain("dummycomment");
      expect(og, payload).toContain("[REDACTED:SECRET]");
    }
  });
});

describe("renderOpenGraphMetaTags", () => {
  test("auto + active mode emits all OGP tags with redacted goal and title", () => {
    const html = renderOpenGraphMetaTags({
      shareUrl: "https://live.example.test/",
      title: "Pairing Session",
      goal: "Debug webhook with Bearer DummyBearerToken123456789",
      admissionMode: "auto",
      state: "active",
    });

    expect(html).toContain('<meta property="og:title" content="peekfeed — Pairing Session" />');
    expect(html).toContain(
      '<meta property="og:description" content="Debug webhook with Bearer [REDACTED:BEARER]" />',
    );
    expect(html).not.toContain("DummyBearerToken123456789");
    expect(html).toContain('<meta property="og:url" content="https://live.example.test" />');
    expect(html).toContain('<meta property="og:type" content="website" />');
    expect(html).toContain('<meta name="theme-color" content="#34D399" />');
  });

  test("escapes XSS payloads in title, goal, and shareUrl", () => {
    const xssPayload = '"><script>alert("xss")</script>';
    const html = renderOpenGraphMetaTags({
      shareUrl: `https://xss.example.test/?q=${xssPayload}`,
      title: `Title ${xssPayload}`,
      goal: `Goal ${xssPayload}`,
      admissionMode: "auto",
      state: "active",
    });

    expect(html).not.toContain("<script>");
    expect(html).not.toContain('"><script>');
    expect(html).toContain("&quot;&gt;&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;");
  });

  test("manual mode strictly withholds goal and title", () => {
    const html = renderOpenGraphMetaTags({
      shareUrl: "https://knock.example.test",
      title: "Confidential Roadmap",
      goal: "Confidential rollout details for customer X",
      admissionMode: "manual",
      state: "active",
    });

    expect(html).not.toContain("Confidential Roadmap");
    expect(html).not.toContain("Confidential rollout details");
    expect(html).toContain("knock approval required");
    expect(html).toContain('<meta property="og:type" content="website" />');
    expect(html).toContain('<meta name="theme-color" content="#34D399" />');
  });

  test("stopped and expired states strictly withhold goal and title even in auto mode", () => {
    for (const state of ["stopped", "expired"] as const) {
      const html = renderOpenGraphMetaTags({
        shareUrl: "https://ended.example.test",
        title: "Sensitive Title",
        goal: "Sensitive Goal Details",
        admissionMode: "auto",
        state,
      });

      expect(html).not.toContain("Sensitive Title");
      expect(html).not.toContain("Sensitive Goal Details");
      expect(html).toContain("This shared session has ended");
    }
  });
});

describe("Web UI integration", () => {
  test("renderGuestUiHtml injects ogMetaTags inside <head> and stays backward compatible when omitted", () => {
    const ogMetaTags = renderOpenGraphMetaTags({
      shareUrl: "https://guest.example.test",
      goal: "Ship Discord sharing support",
      admissionMode: "auto",
      state: "active",
    });

    const withOg = renderGuestUiHtml({
      shareUrl: "https://guest.example.test",
      ogMetaTags,
    });
    const headEndIdx = withOg.indexOf("</head>");
    expect(headEndIdx).toBeGreaterThan(0);
    const headSection = withOg.slice(0, headEndIdx);
    expect(headSection).toContain('property="og:title"');
    expect(headSection).toContain('property="og:description"');
    expect(headSection).toContain("Ship Discord sharing support");
    expect(headSection).toContain('name="theme-color" content="#34D399"');

    const withoutOg = renderGuestUiHtml({
      shareUrl: "https://guest.example.test",
    });
    expect(withoutOg).toContain("<title>peekfeed — Shared Session</title>");
    expect(withoutOg).not.toContain('property="og:title"');
  });

  test("renderHostUiHtml includes Discord copy + compact URL copy while preserving existing controls and XSS-safe handlers", () => {
    const html = renderHostUiHtml({
      hostToken: "dummy-host-token-123",
      shareUrl: "https://host.example.test",
    });

    // New Discord copy & compact URL copy buttons backed by server discordShareText
    expect(html).toContain('id="btn-copy-discord"');
    expect(html).toContain("Discord用コピー");
    expect(html).toContain('id="btn-copy-url"');
    expect(html).toContain("data.discordShareText");
    expect(html).not.toContain('id="btn-copy-link"');

    // No unsafe inline onclick handlers for attachment toggling
    expect(html).not.toContain("onclick=");
    expect(html).toContain("data-att-id");

    // Existing controls remain intact (upgraded to 3-mode disclosure ceiling)
    expect(html).toContain('id="lvl-all"');
    expect(html).toContain('id="lvl-chat-only"');
    expect(html).toContain('id="lvl-act"');
    expect(html).toContain("すべて");
    expect(html).toContain("会話のみ");
    expect(html).toContain("ログのみ");
    expect(html).toContain("自動承認");
    expect(html).toContain("手動ノック");
    expect(html).toContain('data-ttl="30m"');
    expect(html).toContain('data-ttl="1h"');
    expect(html).toContain('data-ttl="4h"');
    expect(html).toContain('id="ttl-custom-btn"');
    expect(html).toContain('id="knock-pill"');
    expect(html).toContain('id="btn-stop"');

    // Verify inline script syntax is valid JavaScript
    const scriptMatch = html.match(/<script>([\s\S]*?)<\/script>/);
    expect(scriptMatch).not.toBeNull();
    expect(() => new Function(scriptMatch![1]!)).not.toThrow();
  });
});
