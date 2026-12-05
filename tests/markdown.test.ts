import { describe, expect, test } from "bun:test";
import {
  BROWSER_MARKDOWN_SCRIPT,
  MARKDOWN_CSS,
  renderSafeDiff,
  renderSafeMarkdown,
} from "../src/web/markdown.ts";

const ALLOWED_TAGS = new Set([
  "div",
  "p",
  "br",
  "h1",
  "h2",
  "h3",
  "h4",
  "h5",
  "h6",
  "hr",
  "blockquote",
  "ul",
  "ol",
  "li",
  "table",
  "thead",
  "tbody",
  "tr",
  "th",
  "td",
  "pre",
  "code",
  "span",
  "strong",
  "em",
  "del",
  "a",
  "button",
]);

function assertOnlySafeHtmlTags(html: string): void {
  expect(html.toLowerCase()).not.toContain("<script");
  expect(html.toLowerCase()).not.toContain("<img");
  expect(html.toLowerCase()).not.toContain("<svg");
  expect(html.toLowerCase()).not.toContain("<iframe");

  const tagRegex = /<\/?([a-zA-Z0-9-]+)([^>]*)>/g;
  let match: RegExpExecArray | null;
  while ((match = tagRegex.exec(html)) !== null) {
    const tagName = (match[1] ?? "").toLowerCase();
    const attrs = match[2] ?? "";
    expect(ALLOWED_TAGS.has(tagName)).toBe(true);
    expect(/\bon[a-z]+\s*=/i.test(attrs)).toBe(false);
    expect(/javascript\s*:/i.test(attrs)).toBe(false);
    expect(/data\s*:/i.test(attrs)).toBe(false);
    expect(/vbscript\s*:/i.test(attrs)).toBe(false);
    if (tagName === "a" && !match[0].startsWith("</")) {
      expect(attrs).toContain('target="_blank"');
      expect(attrs).toContain('rel="noopener noreferrer"');
      const hrefMatch = /href="([^"]*)"/.exec(attrs);
      expect(hrefMatch).not.toBeNull();
      expect(/^https?:\/\//i.test(hrefMatch?.[1] ?? "")).toBe(true);
    }
  }
}

describe("renderSafeMarkdown — Markdown features", () => {
  test("handles empty and whitespace-only input gracefully", () => {
    expect(renderSafeMarkdown("")).toBe("");
    expect(renderSafeMarkdown("   \n\t\r\n  ")).toBe("");
  });

  test("renders headings h1 through h4 with inline formatting", () => {
    const md = [
      "# Title **One**",
      "## Section `two`",
      "### Sub *three*",
      "#### Detail ~~four~~",
    ].join("\n\n");
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toContain("<h1>Title <strong>One</strong></h1>");
    expect(html).toContain("<h2>Section <code>two</code></h2>");
    expect(html).toContain("<h3>Sub <em>three</em></h3>");
    expect(html).toContain("<h4>Detail <del>four</del></h4>");
  });

  test("renders paragraphs and single line breaks", () => {
    const md = "First line\nSecond line\n\nSecond paragraph";
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toBe(
      '<div class="md-body"><p>First line<br>Second line</p><p>Second paragraph</p></div>'
    );
  });

  test("renders bold, italic, bold-italic, strikethrough and preserves snake_case", () => {
    const md =
      "**bold** and *italic* and ***both*** and ~~old~~ plus snake_case_var and 2 * 3 * 4";
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toContain("<strong>bold</strong>");
    expect(html).toContain("<em>italic</em>");
    expect(html).toContain("<strong><em>both</em></strong>");
    expect(html).toContain("<del>old</del>");
    expect(html).toContain("snake_case_var");
    expect(html).toContain("2 * 3 * 4");
  });

  test("preserves inline code untouched (no bold, italic, link, or HTML parsing inside)", () => {
    const md =
      "Use `**not bold** *not italic* ~~nope~~ [x](https://example.com) <b>raw</b>` and ``a `b` c``.";
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toContain(
      "<code>**not bold** *not italic* ~~nope~~ [x](https://example.com) &lt;b&gt;raw&lt;/b&gt;</code>"
    );
    expect(html).toContain("<code>a `b` c</code>");
    expect(html).not.toContain("<strong>");
    expect(html).not.toContain("<a ");
  });

  test("renders fenced code blocks (``` and ~~~) with language badge and safe Copy button", () => {
    const md = [
      "```ts",
      "const msg = '**not bold** <script>alert(1)</script>';",
      "```",
      "",
      "~~~bash",
      "echo 'hello'",
      "~~~",
    ].join("\n");
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);

    expect(html).toContain('<div class="md-code-wrap">');
    expect(html).toContain('<div class="md-code-head">');
    expect(html).toContain('<span class="md-code-lang">ts</span>');
    expect(html).toContain('<span class="md-code-lang">bash</span>');
    expect(html).toContain(
      '<button type="button" class="md-copy-btn" data-copy-code="1">Copy</button>'
    );
    expect(html).toContain(
      "const msg = &#39;**not bold** &lt;script&gt;alert(1)&lt;/script&gt;&#39;;"
    );
    expect(html).not.toContain("<strong>");
    expect(html).not.toContain("onclick=");
  });

  test("supports 4-backtick fences containing triple backticks", () => {
    const md = ["````markdown", "```js", "const x = 1;", "```", "````"].join("\n");
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toContain('<span class="md-code-lang">markdown</span>');
    expect(html).toContain("```js\nconst x = 1;\n```");
  });

  test("renders horizontal rules (---, ***, ___)", () => {
    const md = "Above\n\n---\n\n***\n\n___\n\nBelow";
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html.match(/<hr>/g)?.length).toBe(3);
  });

  test("renders single-line and multi-line blockquotes", () => {
    const md = ["> First quote line", "> Second **bold** line", "", "> > Nested quote"].join("\n");
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toContain(
      "<blockquote><p>First quote line<br>Second <strong>bold</strong> line</p></blockquote>"
    );
    expect(html).toContain("<blockquote><blockquote><p>Nested quote</p></blockquote></blockquote>");
  });

  test("renders unordered, ordered, and nested lists", () => {
    const md = [
      "- alpha",
      "- beta",
      "  - nested one",
      "  - nested two",
      "* gamma",
      "",
      "1. first",
      "2. second",
    ].join("\n");
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toContain("<ul><li>alpha</li><li>beta<ul><li>nested one</li><li>nested two</li></ul></li><li>gamma</li></ul>");
    expect(html).toContain("<ol><li>first</li><li>second</li></ol>");
  });

  test("renders GFM tables with alignment and inline formatting", () => {
    const md = [
      "| Name | Role | Score |",
      "| :--- | :---: | ---: |",
      "| `alpha` | **lead** | 100 |",
      "| a \\| b | `x | y` | 42 |",
    ].join("\n");
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toContain('<div class="md-table-wrap"><table>');
    expect(html).toContain('<th class="md-align-left">Name</th>');
    expect(html).toContain('<th class="md-align-center">Role</th>');
    expect(html).toContain('<th class="md-align-right">Score</th>');
    expect(html).toContain('<td class="md-align-left"><code>alpha</code></td>');
    expect(html).toContain('<td class="md-align-center"><strong>lead</strong></td>');
    expect(html).toContain('<td class="md-align-left">a | b</td>');
    expect(html).toContain('<td class="md-align-center"><code>x | y</code></td>');
  });

  test("renders allowed http/https links safely with target and rel attributes", () => {
    const md =
      "Visit [Docs](https://example.com/a?x=1&y=2) and [Wiki](https://en.wikipedia.org/wiki/Function_(mathematics)) and [Local](http://localhost:3000/test).";
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toContain(
      '<a href="https://example.com/a?x=1&amp;y=2" target="_blank" rel="noopener noreferrer">Docs</a>'
    );
    expect(html).toContain(
      '<a href="https://en.wikipedia.org/wiki/Function_(mathematics)" target="_blank" rel="noopener noreferrer">Wiki</a>'
    );
    expect(html).toContain(
      '<a href="http://localhost:3000/test" target="_blank" rel="noopener noreferrer">Local</a>'
    );
  });
});

describe("renderSafeMarkdown — XSS & injection defense", () => {
  test("escapes raw <script> tags as harmless visible text", () => {
    const html = renderSafeMarkdown("<script>alert(1)</script>");
    assertOnlySafeHtmlTags(html);
    expect(html).toBe('<div class="md-body"><p>&lt;script&gt;alert(1)&lt;/script&gt;</p></div>');
    expect(html.toLowerCase()).not.toContain("<script");
  });

  test("escapes raw <img>, <svg>, and <iframe> tags as harmless visible text", () => {
    const payloads = [
      "<img src=x onerror=alert(1)>",
      "<svg onload=alert(1)>",
      '<iframe src="javascript:alert(1)"></iframe>',
    ];
    for (const payload of payloads) {
      const html = renderSafeMarkdown(payload);
      assertOnlySafeHtmlTags(html);
      expect(html).toContain("&lt;");
      expect(html).toContain("&gt;");
    }
  });

  test("rejects javascript:, mixed-case JaVaScRiPt:, data:, vbscript:, file://, t3-thread://, and relative links", () => {
    const cases = [
      "[click](javascript:alert(1))",
      "[click](JaVaScRiPt:alert(1))",
      "[click](data:text/html,<script>alert(1)</script>)",
      "[click](vbscript:msgbox(1))",
      "[click](file:///etc/passwd)",
      "[click](t3-thread://thread-123)",
      "[click](/relative/path)",
      "[click](//evil.example/payload)",
    ];
    for (const md of cases) {
      const html = renderSafeMarkdown(md);
      assertOnlySafeHtmlTags(html);
      expect(html).toBe('<div class="md-body"><p><span class="md-link-plain">click</span></p></div>');
      expect(html).not.toContain("<a ");
      expect(html).not.toContain("href=");
      expect(html.toLowerCase()).not.toContain("javascript:");
      expect(html.toLowerCase()).not.toContain("<script");
    }
  });

  test("blocks quote breakout and event handler injection in link URLs", () => {
    const cases = [
      '[click](https://example.com" onclick="alert(1))',
      "[click](https://example.com' onmouseover='alert(1))",
      "[click](https://example.com><script>alert(1)</script>)",
      "[click](https://example.com\tjavascript:alert(1))",
      "[click](https://example.com\u00a0foo)",
      "[click](https://example.com\u0000foo)",
    ];
    for (const md of cases) {
      const html = renderSafeMarkdown(md);
      assertOnlySafeHtmlTags(html);
      expect(html).toBe('<div class="md-body"><p><span class="md-link-plain">click</span></p></div>');
      expect(html).not.toContain("<a ");
      expect(html).not.toContain("onclick=");
      expect(html).not.toContain("onmouseover=");
      expect(html).not.toContain("<script");
    }
  });

  test("never emits <img> tags for markdown image syntax and survives deep nesting", () => {
    const imgHtml = renderSafeMarkdown("![tracker](https://evil.example/pixel.png)");
    assertOnlySafeHtmlTags(imgHtml);
    expect(imgHtml.toLowerCase()).not.toContain("<img");

    const deepQuote = `${"> ".repeat(30)}still safe <script>x</script>`;
    const deepHtml = renderSafeMarkdown(deepQuote);
    assertOnlySafeHtmlTags(deepHtml);
    expect(deepHtml).toContain("still safe &lt;script&gt;x&lt;/script&gt;");
  });

  test("escapes HTML inside allowed link labels", () => {
    const html = renderSafeMarkdown("[<script>alert(1)</script>](https://example.com)");
    assertOnlySafeHtmlTags(html);
    expect(html).toContain(
      '<a href="https://example.com" target="_blank" rel="noopener noreferrer">&lt;script&gt;alert(1)&lt;/script&gt;</a>'
    );
    expect(html.toLowerCase()).not.toContain("<script");
  });

  test("neutralizes fenced code block language tag injection", () => {
    const md1 = ['```js"><script>alert(1)</script>', "console.log(1);", "```"].join("\n");
    const html1 = renderSafeMarkdown(md1);
    assertOnlySafeHtmlTags(html1);
    expect(html1).toContain('<span class="md-code-lang">js</span>');
    expect(html1.toLowerCase()).not.toContain("<script");
    expect(html1.toLowerCase()).not.toContain("alert(1)");

    const md2 = ['```"><img src=x onerror=alert(1)>', "safe", "```"].join("\n");
    const html2 = renderSafeMarkdown(md2);
    assertOnlySafeHtmlTags(html2);
    expect(html2).toContain('<span class="md-code-lang"></span>');
    expect(html2.toLowerCase()).not.toContain("onerror=");
  });

  test("escapes raw HTML inside tables, lists, and blockquotes", () => {
    const md = [
      "> <script>alert(1)</script>",
      "",
      "- <img src=x onerror=alert(1)>",
      "",
      "| Col |",
      "| --- |",
      "| <svg onload=alert(1)> |",
    ].join("\n");
    const html = renderSafeMarkdown(md);
    assertOnlySafeHtmlTags(html);
    expect(html).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(html).toContain("&lt;img src=x onerror=alert(1)&gt;");
    expect(html).toContain("&lt;svg onload=alert(1)&gt;");
  });
});

describe("renderSafeDiff", () => {
  test("handles empty and whitespace-only diffs gracefully", () => {
    expect(renderSafeDiff("")).toBe("");
    expect(renderSafeDiff("   \n\t  ")).toBe("");
  });

  test("classifies meta, hunk, add, del, and context lines and escapes HTML", () => {
    const patch = [
      "diff --git a/src/app.ts b/src/app.ts",
      "index 1111111..2222222 100644",
      "--- a/src/app.ts",
      "+++ b/src/app.ts",
      "@@ -1,3 +1,4 @@",
      " const safe = true;",
      '-const oldHtml = "<script>alert(1)</script>";',
      '+const newHtml = "<img src=x onerror=alert(1)> & ok";',
      "----",
      "++++",
    ].join("\n");

    const html = renderSafeDiff(patch);
    assertOnlySafeHtmlTags(html);
    expect(html.startsWith('<pre class="diff-block"><code>')).toBe(true);
    expect(html.endsWith("</code></pre>")).toBe(true);

    expect(html).toContain('<span class="diff-line diff-meta">diff --git a/src/app.ts b/src/app.ts</span>');
    expect(html).toContain('<span class="diff-line diff-meta">--- a/src/app.ts</span>');
    expect(html).toContain('<span class="diff-line diff-meta">+++ b/src/app.ts</span>');
    expect(html).toContain('<span class="diff-line diff-hunk">@@ -1,3 +1,4 @@</span>');
    expect(html).toContain('<span class="diff-line diff-ctx"> const safe = true;</span>');
    expect(html).toContain(
      '<span class="diff-line diff-del">-const oldHtml = &quot;&lt;script&gt;alert(1)&lt;/script&gt;&quot;;</span>'
    );
    expect(html).toContain(
      '<span class="diff-line diff-add">+const newHtml = &quot;&lt;img src=x onerror=alert(1)&gt; &amp; ok&quot;;</span>'
    );
    expect(html).toContain('<span class="diff-line diff-del">----</span>');
    expect(html).toContain('<span class="diff-line diff-add">++++</span>');
  });

  test("caps huge diffs at 300 lines with a truncation notice", () => {
    const exact300 = Array.from({ length: 300 }, (_, i) => `+line ${i + 1}`).join("\n");
    const html300 = renderSafeDiff(exact300);
    expect(html300).not.toContain("diff-truncated");
    expect(html300.match(/class="diff-line /g)?.length).toBe(300);

    const lines350 = Array.from({ length: 350 }, (_, i) => `+line ${i + 1}`).join("\n");
    const html350 = renderSafeDiff(lines350);
    assertOnlySafeHtmlTags(html350);
    expect(html350).toContain("diff-truncated");
    expect(html350).toContain("... (50 more lines truncated)");
    expect(html350).toContain("+line 300");
    expect(html350).not.toContain("+line 301");
    // 300 rendered diff lines + 1 truncated notice line
    expect(html350.match(/class="diff-line /g)?.length).toBe(301);
  });
});

describe("BROWSER_MARKDOWN_SCRIPT & MARKDOWN_CSS", () => {
  test("BROWSER_MARKDOWN_SCRIPT is safe to embed in <script> and runs in strict mode", () => {
    expect(BROWSER_MARKDOWN_SCRIPT.toLowerCase()).not.toContain("</script");

    const fakeWindow: {
      peekfeedMarkdown?: {
        renderSafeMarkdown: (md: string) => string;
        renderSafeDiff: (diff: string) => string;
      };
    } = {};

    const evaluate = new Function("window", '"use strict";\n' + BROWSER_MARKDOWN_SCRIPT);
    evaluate(fakeWindow);

    expect(fakeWindow.peekfeedMarkdown).toBeDefined();
    expect(typeof fakeWindow.peekfeedMarkdown?.renderSafeMarkdown).toBe("function");
    expect(typeof fakeWindow.peekfeedMarkdown?.renderSafeDiff).toBe("function");

    const mdSamples = [
      "",
      "# Heading\n\nParagraph with **bold**, *italic*, ~~strike~~, `**code**`, and [safe](https://example.com?a=1&b=2).",
      "[bad](javascript:alert(1)) [breakout](https://example.com\" onclick=\"alert(1)) <script>alert(1)</script>",
      "```js\"><script>alert(1)</script>\nconst a = 1 < 2;\n```\n\n> quoted\n> lines\n\n- one\n- two\n\n| H1 | H2 |\n| --- | ---: |\n| `c1` | **c2** |",
    ];

    for (const sample of mdSamples) {
      expect(fakeWindow.peekfeedMarkdown!.renderSafeMarkdown(sample)).toBe(
        renderSafeMarkdown(sample)
      );
    }

    const diffSamples = [
      "",
      "diff --git a/a.ts b/a.ts\n--- a/a.ts\n+++ b/a.ts\n@@ -1 +1 @@\n-<script>\n+ok",
      Array.from({ length: 305 }, (_, i) => `+row ${i}`).join("\n"),
    ];

    for (const sample of diffSamples) {
      expect(fakeWindow.peekfeedMarkdown!.renderSafeDiff(sample)).toBe(renderSafeDiff(sample));
    }
  });

  test("MARKDOWN_CSS defines Obsidian styles for markdown and diff elements", () => {
    for (const selector of [
      ".md-body",
      ".md-code-wrap",
      ".md-code-head",
      ".md-copy-btn",
      ".diff-block",
      ".diff-add",
      ".diff-del",
      ".diff-hunk",
      ".diff-meta",
    ]) {
      expect(MARKDOWN_CSS).toContain(selector);
    }
  });

  test("bounds adversarial wide/tall Markdown tables and repeated unclosed backtick lookaheads", () => {
    const header = "| " + Array.from({ length: 60 }, (_, i) => `c${i}`).join(" | ") + " |";
    const sep = "| " + Array.from({ length: 60 }, () => "---").join(" | ") + " |";
    const body = Array.from({ length: 200 }, () => "| x |").join("\n");
    const tableHtml = renderSafeMarkdown(`${header}\n${sep}\n${body}`);
    assertOnlySafeHtmlTags(tableHtml);
    expect(tableHtml).toContain("table truncated for display safety");
    expect((tableHtml.match(/<td/g) ?? []).length).toBeLessThanOrEqual(2000);

    // Repeated unclosed backticks inside link/emphasis lookahead must finish quickly
    const adversarial = "[`a ".repeat(2000) + "*".repeat(500);
    const start = performance.now();
    const out = renderSafeMarkdown(adversarial);
    const elapsedMs = performance.now() - start;
    expect(out.length).toBeGreaterThan(0);
    expect(elapsedMs).toBeLessThan(250);
  });
});
