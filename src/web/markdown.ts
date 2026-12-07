const CORE_IMPL_SOURCE = String.raw`"use strict";

var MAX_BLOCK_DEPTH = 8;
var MAX_INLINE_DEPTH = 12;
var MAX_DIFF_LINES = 300;
var MAX_DIFF_CHARS = 32000;
var MAX_DIFF_LINE_CHARS = 4000;

function escapeHtml(value) {
  if (value == null) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function sanitizeCodeLang(rawInfo) {
  var trimmed = String(rawInfo == null ? "" : rawInfo).trim();
  if (!trimmed) return "";
  var match = /^[A-Za-z0-9_.#+-]{1,32}/.exec(trimmed);
  return match ? match[0] : "";
}

function sanitizeLinkUrl(rawUrl) {
  if (typeof rawUrl !== "string") return null;
  var trimmed = rawUrl.trim();
  if (!trimmed) return null;
  if (/[\x00-\x20\x7f\s"'<>\\]/.test(trimmed) || trimmed.indexOf("\x60") !== -1) {
    return null;
  }
  if (!/^https?:\/\//i.test(trimmed)) {
    return null;
  }
  try {
    var parsed = new URL(trimmed);
    if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
      return null;
    }
    if (!parsed.hostname) {
      return null;
    }
    return trimmed;
  } catch (_err) {
    return null;
  }
}

function findMatchingCodeClose(text, fromIndex, tickLen, maxEnd) {
  var len = typeof maxEnd === "number" && maxEnd < text.length ? maxEnd : text.length;
  var i = fromIndex;
  while (i < len) {
    if (text.charCodeAt(i) === 96) {
      var run = 0;
      while (i + run < len && text.charCodeAt(i + run) === 96) {
        run += 1;
      }
      if (run === tickLen) {
        return i;
      }
      i += run;
    } else {
      i += 1;
    }
  }
  return -1;
}

function skipCodeSpan(text, pos, maxEnd) {
  var len = typeof maxEnd === "number" && maxEnd < text.length ? maxEnd : text.length;
  var run = 0;
  while (pos + run < len && text.charCodeAt(pos + run) === 96) {
    run += 1;
  }
  var close = findMatchingCodeClose(text, pos + run, run, len);
  if (close === -1) {
    return pos + run;
  }
  return close + run;
}

function findClosingDelimiter(text, fromIndex, delim) {
  var len = Math.min(text.length, fromIndex + 4096);
  var dLen = delim.length;
  var i = fromIndex;
  while (i <= len - dLen) {
    var ch = text.charCodeAt(i);
    if (ch === 92 && i + 1 < len) {
      i += 2;
      continue;
    }
    if (ch === 96) {
      i = skipCodeSpan(text, i, len);
      continue;
    }
    if (text.slice(i, i + dLen) === delim) {
      var prev = text.charAt(i - 1);
      if (prev && !/\s/.test(prev)) {
        if (delim === "*") {
          var nextCh = text.charAt(i + 1);
          if (nextCh === "*") {
            var prevCh = text.charAt(i - 1);
            if (prevCh !== "*") {
              // Allow single '*' closing right before '**' in '**bold *italic***'
              if (text.charAt(i + 2) === "*") {
                return i;
              }
              i += 2;
              continue;
            }
          }
          return i;
        }
        return i;
      }
    }
    i += 1;
  }
  return -1;
}

function parseLinkAt(text, startIndex) {
  var len = Math.min(text.length, startIndex + 4096);
  if (text.charAt(startIndex) !== "[") return null;

  var i = startIndex + 1;
  var bracketDepth = 1;
  while (i < len && bracketDepth > 0) {
    var code = text.charCodeAt(i);
    if (code === 92 && i + 1 < len) {
      i += 2;
      continue;
    }
    if (code === 96) {
      i = skipCodeSpan(text, i, len);
      continue;
    }
    if (code === 91) {
      bracketDepth += 1;
    } else if (code === 93) {
      bracketDepth -= 1;
      if (bracketDepth === 0) break;
    }
    i += 1;
  }

  if (bracketDepth !== 0) return null;
  var closeBracket = i;
  if (text.charAt(closeBracket + 1) !== "(") return null;

  var j = closeBracket + 2;
  var parenDepth = 1;
  while (j < len && parenDepth > 0) {
    var c = text.charCodeAt(j);
    if (c === 10) {
      return null;
    }
    if (c === 92 && j + 1 < len) {
      j += 2;
      continue;
    }
    if (c === 40) {
      parenDepth += 1;
    } else if (c === 41) {
      parenDepth -= 1;
      if (parenDepth === 0) break;
    }
    j += 1;
  }

  if (parenDepth !== 0) return null;

  return {
    label: text.slice(startIndex + 1, closeBracket),
    url: text.slice(closeBracket + 2, j),
    endIndex: j + 1,
  };
}

function renderInline(text, depth, insideLink) {
  if (!text) return "";
  var curDepth = depth || 0;
  if (curDepth >= MAX_INLINE_DEPTH) {
    return escapeHtml(text).replace(/\n/g, "<br>");
  }

  var out = "";
  var len = text.length;
  var i = 0;

  while (i < len) {
    var ch = text.charAt(i);

    if (ch === "\n") {
      out += "<br>";
      i += 1;
      continue;
    }

    if (ch === "\\" && i + 1 < len && /[\\*_~[\]()#+\-!|\x60]/.test(text.charAt(i + 1))) {
      out += escapeHtml(text.charAt(i + 1));
      i += 2;
      continue;
    }

    // Inline code span: preserve raw text untouched except HTML-escaping
    if (ch === "\x60") {
      var tickLen = 0;
      while (i + tickLen < len && text.charCodeAt(i + tickLen) === 96) {
        tickLen += 1;
      }
      var closeTick = findMatchingCodeClose(text, i + tickLen, tickLen);
      if (closeTick !== -1) {
        var codeContent = text.slice(i + tickLen, closeTick);
        if (
          codeContent.length >= 2 &&
          codeContent.charAt(0) === " " &&
          codeContent.charAt(codeContent.length - 1) === " " &&
          /[^ ]/.test(codeContent)
        ) {
          codeContent = codeContent.slice(1, -1);
        }
        out += "<code>" + escapeHtml(codeContent) + "</code>";
        i = closeTick + tickLen;
        continue;
      }
      out += escapeHtml(text.slice(i, i + tickLen));
      i += tickLen;
      continue;
    }

    // Links: [label](url) with strict http/https allowlist
    if (ch === "[" && !insideLink) {
      var link = parseLinkAt(text, i);
      if (link) {
        var renderedLabel = renderInline(link.label, curDepth + 1, true);
        var safeUrl = sanitizeLinkUrl(link.url);
        if (safeUrl) {
          out +=
            '<a href="' +
            escapeHtml(safeUrl) +
            '" target="_blank" rel="noopener noreferrer">' +
            renderedLabel +
            "</a>";
        } else {
          out += '<span class="md-link-plain">' + renderedLabel + "</span>";
        }
        i = link.endIndex;
        continue;
      }
    }

    // Bold + Italic: ***text***
    if (text.slice(i, i + 3) === "***" && i + 3 < len && !/\s/.test(text.charAt(i + 3))) {
      var closeTriple = findClosingDelimiter(text, i + 3, "***");
      if (closeTriple !== -1 && closeTriple > i + 3) {
        out +=
          "<strong><em>" +
          renderInline(text.slice(i + 3, closeTriple), curDepth + 1, insideLink) +
          "</em></strong>";
        i = closeTriple + 3;
        continue;
      }
    }

    // Bold: **text**
    if (text.slice(i, i + 2) === "**" && i + 2 < len && !/\s/.test(text.charAt(i + 2))) {
      var closeBold = findClosingDelimiter(text, i + 2, "**");
      if (closeBold !== -1 && closeBold > i + 2) {
        out +=
          "<strong>" +
          renderInline(text.slice(i + 2, closeBold), curDepth + 1, insideLink) +
          "</strong>";
        i = closeBold + 2;
        continue;
      }
    }

    // Strikethrough: ~~text~~
    if (text.slice(i, i + 2) === "~~" && i + 2 < len && !/\s/.test(text.charAt(i + 2))) {
      var closeStrike = findClosingDelimiter(text, i + 2, "~~");
      if (closeStrike !== -1 && closeStrike > i + 2) {
        out +=
          "<del>" +
          renderInline(text.slice(i + 2, closeStrike), curDepth + 1, insideLink) +
          "</del>";
        i = closeStrike + 2;
        continue;
      }
    }

    // Italic: *text*
    if (
      ch === "*" &&
      text.charAt(i + 1) !== "*" &&
      i + 1 < len &&
      !/\s/.test(text.charAt(i + 1))
    ) {
      var closeItalic = findClosingDelimiter(text, i + 1, "*");
      if (closeItalic !== -1 && closeItalic > i + 1) {
        out +=
          "<em>" +
          renderInline(text.slice(i + 1, closeItalic), curDepth + 1, insideLink) +
          "</em>";
        i = closeItalic + 1;
        continue;
      }
    }

    out += escapeHtml(ch);
    i += 1;
  }

  return out;
}

function matchFenceOpen(line) {
  var m = /^[ \t]{0,3}(\x60{3,}|~{3,})([^\n]*)$/.exec(line);
  if (!m) return null;
  var marker = m[1];
  var info = m[2] || "";
  if (marker.charAt(0) === "\x60" && info.indexOf("\x60") !== -1) {
    return null;
  }
  return {
    char: marker.charAt(0),
    len: marker.length,
    lang: sanitizeCodeLang(info),
  };
}

function isFenceClose(line, fenceChar, fenceLen) {
  var len = line.length;
  var start = 0;
  while (start < len && start < 3) {
    var ch = line.charCodeAt(start);
    if (ch !== 32 && ch !== 9) break;
    start += 1;
  }
  var end = len;
  while (end > start) {
    var ech = line.charCodeAt(end - 1);
    if (ech !== 32 && ech !== 9) break;
    end -= 1;
  }
  if (end - start < fenceLen) return false;
  for (var i = start; i < end; i += 1) {
    if (line.charAt(i) !== fenceChar) return false;
  }
  return true;
}

function isHorizontalRule(line) {
  return /^[ \t]{0,3}(?:(\*[ \t]*){3,}|(-[ \t]*){3,}|(_[ \t]*){3,})$/.test(line);
}

function matchHeading(line) {
  var len = line.length;
  var i = 0;
  while (i < len && i < 3) {
    var ch = line.charCodeAt(i);
    if (ch !== 32 && ch !== 9) break;
    i += 1;
  }
  var hashStart = i;
  while (i < len && line.charCodeAt(i) === 35) {
    i += 1;
  }
  var level = i - hashStart;
  if (level < 1 || level > 6) return null;
  var spaceStart = i;
  while (i < len) {
    var sch = line.charCodeAt(i);
    if (sch !== 32 && sch !== 9) break;
    i += 1;
  }
  if (i === spaceStart) return null;
  if (i === len) {
    if (i - spaceStart < 2) return null;
    return { level: level, text: line.charAt(len - 1) };
  }
  var end = len;
  while (end > i) {
    var ech = line.charCodeAt(end - 1);
    if (ech !== 32 && ech !== 9) break;
    end -= 1;
  }
  for (var j = i; j < end; j += 1) {
    var c = line.charCodeAt(j);
    if (c === 10 || c === 13 || c === 0x2028 || c === 0x2029) return null;
  }
  var hashEnd = end;
  while (hashEnd > i && line.charCodeAt(hashEnd - 1) === 35) {
    hashEnd -= 1;
  }
  if (hashEnd < end && hashEnd > i) {
    var prev = line.charCodeAt(hashEnd - 1);
    if (prev === 32 || prev === 9) {
      var trimmedEnd = hashEnd;
      while (trimmedEnd > i) {
        var tch = line.charCodeAt(trimmedEnd - 1);
        if (tch !== 32 && tch !== 9) break;
        trimmedEnd -= 1;
      }
      end = trimmedEnd;
    }
  }
  return { level: level, text: line.slice(i, end) };
}

function isBlockquoteLine(line) {
  return /^[ \t]{0,3}>/.test(line);
}

function matchListItem(line) {
  if (isHorizontalRule(line)) return null;
  var ul = /^([ \t]*)([-*+])[ \t]+(.*)$/.exec(line);
  if (ul) {
    return {
      ordered: false,
      indent: ul[1].replace(/\t/g, "  ").length,
      start: 1,
      text: ul[3],
    };
  }
  var ol = /^([ \t]*)(\d{1,9})\.[ \t]+(.*)$/.exec(line);
  if (ol) {
    return {
      ordered: true,
      indent: ol[1].replace(/\t/g, "  ").length,
      start: parseInt(ol[2], 10) || 1,
      text: ol[3],
    };
  }
  return null;
}

function splitTableCells(line) {
  var trimmed = line.trim();
  if (!trimmed || trimmed.indexOf("|") === -1) return null;

  var cells = [];
  var current = "";
  var i = 0;
  var len = trimmed.length;
  while (i < len) {
    var ch = trimmed.charAt(i);
    if (ch === "\\" && i + 1 < len && trimmed.charAt(i + 1) === "|") {
      current += "|";
      i += 2;
      continue;
    }
    if (ch === "\x60") {
      var nextPos = skipCodeSpan(trimmed, i);
      current += trimmed.slice(i, nextPos);
      i = nextPos;
      continue;
    }
    if (ch === "|") {
      cells.push(current.trim());
      current = "";
      i += 1;
      continue;
    }
    current += ch;
    i += 1;
  }
  cells.push(current.trim());

  if (trimmed.charAt(0) === "|" && cells.length > 0 && cells[0] === "") {
    cells.shift();
  }
  if (
    trimmed.charAt(trimmed.length - 1) === "|" &&
    cells.length > 0 &&
    cells[cells.length - 1] === ""
  ) {
    cells.pop();
  }
  return cells.length > 0 ? cells : null;
}

function parseTableDelimiter(line) {
  var cells = splitTableCells(line);
  if (!cells || cells.length === 0) return null;
  var aligns = [];
  for (var i = 0; i < cells.length; i += 1) {
    var cell = cells[i];
    if (!/^:?-{1,}:?$/.test(cell)) return null;
    var left = cell.charAt(0) === ":";
    var right = cell.charAt(cell.length - 1) === ":";
    if (left && right) aligns.push("center");
    else if (right) aligns.push("right");
    else if (left) aligns.push("left");
    else aligns.push("");
  }
  return aligns;
}

function isTableStart(lines, index) {
  if (index + 1 >= lines.length) return false;
  var header = splitTableCells(lines[index]);
  if (!header) return false;
  var aligns = parseTableDelimiter(lines[index + 1]);
  if (!aligns) return false;
  return header.length === aligns.length;
}

function renderCodeBlock(lang, codeLines) {
  var safeLang = escapeHtml(lang);
  var escapedCode = escapeHtml(codeLines.join("\n"));
  return (
    '<div class="md-code-wrap">' +
    '<div class="md-code-head">' +
    '<span class="md-code-lang">' +
    safeLang +
    "</span>" +
    '<button type="button" class="md-copy-btn" data-copy-code="1">Copy</button>' +
    "</div>" +
    '<pre class="md-code-pre"><code>' +
    escapedCode +
    "</code></pre>" +
    "</div>"
  );
}

function renderBlocks(lines, depth) {
  var curDepth = depth || 0;
  var html = [];
  var i = 0;
  var len = lines.length;

  while (i < len) {
    var line = lines[i];

    // Blank line
    if (/^[ \t]*$/.test(line)) {
      i += 1;
      continue;
    }

    // Fenced code block
    var fence = matchFenceOpen(line);
    if (fence) {
      var codeLines = [];
      i += 1;
      while (i < len && !isFenceClose(lines[i], fence.char, fence.len)) {
        codeLines.push(lines[i]);
        i += 1;
      }
      if (i < len) i += 1;
      html.push(renderCodeBlock(fence.lang, codeLines));
      continue;
    }

    // Horizontal rule
    if (isHorizontalRule(line)) {
      html.push("<hr>");
      i += 1;
      continue;
    }

    // Heading
    var heading = matchHeading(line);
    if (heading) {
      html.push(
        "<h" +
          heading.level +
          ">" +
          renderInline(heading.text, 0, false) +
          "</h" +
          heading.level +
          ">"
      );
      i += 1;
      continue;
    }

    // Blockquote
    if (isBlockquoteLine(line)) {
      var quoteLines = [];
      while (i < len && isBlockquoteLine(lines[i])) {
        quoteLines.push(lines[i].replace(/^[ \t]{0,3}>[ \t]?/, ""));
        i += 1;
      }
      var innerQuote =
        curDepth < MAX_BLOCK_DEPTH
          ? renderBlocks(quoteLines, curDepth + 1)
          : "<p>" + renderInline(quoteLines.join("\n"), 0, false) + "</p>";
      html.push("<blockquote>" + innerQuote + "</blockquote>");
      continue;
    }

    // GFM Table
    if (isTableStart(lines, i)) {
      var headerCells = splitTableCells(lines[i]) || [];
      var aligns = parseTableDelimiter(lines[i + 1]) || [];
      i += 2;
      var bodyRows = [];
      while (
        i < len &&
        !/^[ \t]*$/.test(lines[i]) &&
        lines[i].indexOf("|") !== -1 &&
        !matchFenceOpen(lines[i]) &&
        !isHorizontalRule(lines[i]) &&
        !matchHeading(lines[i]) &&
        !isBlockquoteLine(lines[i]) &&
        !matchListItem(lines[i])
      ) {
        var rowCells = splitTableCells(lines[i]);
        if (!rowCells) break;
        bodyRows.push(rowCells);
        i += 1;
      }

      var MAX_TABLE_COLS = 32;
      var MAX_TABLE_CELLS = 2000;
      var colCount = Math.min(headerCells.length, MAX_TABLE_COLS);
      var tableTruncated = headerCells.length > MAX_TABLE_COLS;
      var renderedCells = 0;

      var tableHtml = '<div class="md-table-wrap"><table><thead><tr>';
      for (var hIdx = 0; hIdx < colCount; hIdx += 1) {
        var hAlign = aligns[hIdx] ? ' class="md-align-' + aligns[hIdx] + '"' : "";
        tableHtml += "<th" + hAlign + ">" + renderInline(headerCells[hIdx], 0, false) + "</th>";
        renderedCells += 1;
      }
      tableHtml += "</tr></thead>";

      if (bodyRows.length > 0) {
        tableHtml += "<tbody>";
        for (var rIdx = 0; rIdx < bodyRows.length; rIdx += 1) {
          if (renderedCells + colCount > MAX_TABLE_CELLS) {
            tableTruncated = true;
            break;
          }
          var row = bodyRows[rIdx];
          tableHtml += "<tr>";
          for (var cIdx = 0; cIdx < colCount; cIdx += 1) {
            var cAlign = aligns[cIdx] ? ' class="md-align-' + aligns[cIdx] + '"' : "";
            var cellVal = cIdx < row.length ? row[cIdx] : "";
            tableHtml += "<td" + cAlign + ">" + renderInline(cellVal, 0, false) + "</td>";
            renderedCells += 1;
          }
          tableHtml += "</tr>";
        }
        tableHtml += "</tbody>";
      }
      tableHtml += "</table>";
      if (tableTruncated) {
        tableHtml += '<div class="md-truncated">... (table truncated for display safety)</div>';
      }
      tableHtml += "</div>";
      html.push(tableHtml);
      continue;
    }

    // Unordered or ordered list
    var firstItem = matchListItem(line);
    if (firstItem) {
      var ordered = firstItem.ordered;
      var baseIndent = firstItem.indent;
      var startAttr = ordered && firstItem.start !== 1 ? ' start="' + firstItem.start + '"' : "";
      var tag = ordered ? "ol" : "ul";
      var itemsHtml = [];

      while (i < len) {
        var item = matchListItem(lines[i]);
        if (!item || item.ordered !== ordered || item.indent !== baseIndent) {
          break;
        }
        var itemTextLines = [item.text];
        var nestedLines = [];
        i += 1;

        while (i < len) {
          var nextLine = lines[i];
          if (/^[ \t]*$/.test(nextLine)) {
            break;
          }
          var nextItem = matchListItem(nextLine);
          if (nextItem) {
            if (nextItem.indent > baseIndent) {
              nestedLines.push(nextLine.replace(/^[ \t]{2}/, ""));
              i += 1;
              continue;
            }
            break;
          }
          if (
            matchFenceOpen(nextLine) ||
            isHorizontalRule(nextLine) ||
            matchHeading(nextLine) ||
            isBlockquoteLine(nextLine)
          ) {
            break;
          }
          if (/^[ \t]{2,}/.test(nextLine)) {
            if (nestedLines.length > 0) {
              nestedLines.push(nextLine.replace(/^[ \t]{2}/, ""));
            } else {
              itemTextLines.push(nextLine.trim());
            }
            i += 1;
            continue;
          }
          break;
        }

        var liInner = renderInline(itemTextLines.join("\n"), 0, false);
        if (nestedLines.length > 0 && curDepth < MAX_BLOCK_DEPTH) {
          liInner += renderBlocks(nestedLines, curDepth + 1);
        }
        itemsHtml.push("<li>" + liInner + "</li>");
      }

      html.push("<" + tag + startAttr + ">" + itemsHtml.join("") + "</" + tag + ">");
      continue;
    }

    // Paragraph (collect consecutive non-block lines)
    var paraLines = [];
    while (i < len) {
      var pLine = lines[i];
      if (/^[ \t]*$/.test(pLine)) break;
      if (
        paraLines.length > 0 &&
        (matchFenceOpen(pLine) ||
          isHorizontalRule(pLine) ||
          matchHeading(pLine) ||
          isBlockquoteLine(pLine) ||
          matchListItem(pLine) ||
          isTableStart(lines, i))
      ) {
        break;
      }
      paraLines.push(pLine);
      i += 1;
    }
    html.push("<p>" + renderInline(paraLines.join("\n"), 0, false) + "</p>");
  }

  return html.join("");
}

function renderSafeMarkdown(markdown) {
  if (markdown == null) return "";
  var MAX_INPUT_CHARS = 100000;
  var MAX_OUTPUT_CHARS = 200000;
  var normalized = String(markdown).replace(/\r\n?/g, "\n");
  if (!normalized.trim()) return "";
  var inputTruncated = false;
  if (normalized.length > MAX_INPUT_CHARS) {
    normalized = normalized.slice(0, MAX_INPUT_CHARS);
    inputTruncated = true;
  }
  var inner = renderBlocks(normalized.split("\n"), 0);
  if (!inner) return "";
  if (inner.length > MAX_OUTPUT_CHARS) {
    return (
      '<div class="md-body"><p>' +
      escapeHtml(normalized.slice(0, 8000)) +
      '</p><div class="md-truncated">... (markdown output truncated for display safety)</div></div>'
    );
  }
  if (inputTruncated) {
    inner += '<div class="md-truncated">... (message truncated for display safety)</div>';
  }
  return '<div class="md-body">' + inner + "</div>";
}

function classifyDiffLine(line) {
  if (
    line.indexOf("diff --git") === 0 ||
    (line.indexOf("+++") === 0 && line.indexOf("++++") !== 0) ||
    (line.indexOf("---") === 0 && line.indexOf("----") !== 0) ||
    line.indexOf("index ") === 0 ||
    line.indexOf("new file mode") === 0 ||
    line.indexOf("deleted file mode") === 0 ||
    line.indexOf("old mode ") === 0 ||
    line.indexOf("new mode ") === 0 ||
    line.indexOf("rename from ") === 0 ||
    line.indexOf("rename to ") === 0 ||
    line.indexOf("similarity index ") === 0 ||
    line.indexOf("Binary files ") === 0 ||
    line.indexOf("\\ No newline") === 0
  ) {
    return "diff-meta";
  }
  if (line.indexOf("@@") === 0) {
    return "diff-hunk";
  }
  if (line.charAt(0) === "+") {
    return "diff-add";
  }
  if (line.charAt(0) === "-") {
    return "diff-del";
  }
  return "diff-ctx";
}

function sliceSafeCodeUnits(text, maxLen) {
  if (text.length <= maxLen) return text;
  var end = maxLen;
  if (end > 0) {
    var code = text.charCodeAt(end - 1);
    if (code >= 0xd800 && code <= 0xdbff) {
      end -= 1;
    }
  }
  return text.slice(0, end);
}

function renderSafeDiff(diffPatch) {
  if (diffPatch == null) return "";
  var raw = String(diffPatch);
  if (!raw) return "";

  var charTruncated = raw.length > MAX_DIFF_CHARS;
  var bounded = charTruncated ? sliceSafeCodeUnits(raw, MAX_DIFF_CHARS) : raw;
  var normalized = bounded.replace(/\r\n?/g, "\n");
  if (!normalized.trim()) return "";

  var normLen = normalized.length;
  var effectiveLen =
    normLen > 1 && normalized.charCodeAt(normLen - 1) === 10 ? normLen - 1 : normLen;

  var lines = [];
  var truncatedCount = 0;
  var pos = 0;
  while (pos <= effectiveLen) {
    var nl = normalized.indexOf("\n", pos);
    var lineEnd = nl === -1 || nl > effectiveLen ? effectiveLen : nl;
    if (lines.length < MAX_DIFF_LINES) {
      lines.push(normalized.slice(pos, lineEnd));
    } else {
      truncatedCount += 1;
    }
    if (nl === -1 || nl >= effectiveLen) {
      break;
    }
    pos = nl + 1;
  }

  var parts = [];
  var clippedLineCount = 0;
  for (var i = 0; i < lines.length; i += 1) {
    var line = lines[i];
    var cls = classifyDiffLine(line);
    if (line.length > MAX_DIFF_LINE_CHARS) {
      line = sliceSafeCodeUnits(line, MAX_DIFF_LINE_CHARS) + "...";
      clippedLineCount += 1;
    }
    parts.push('<span class="diff-line ' + cls + '">' + escapeHtml(line) + "</span>");
  }

  if (truncatedCount > 0 || charTruncated || clippedLineCount > 0) {
    var notice;
    if (charTruncated && truncatedCount > 0) {
      notice =
        "... (" +
        truncatedCount +
        "+ more lines truncated; diff exceeded " +
        MAX_DIFF_CHARS +
        " char limit)";
    } else if (charTruncated) {
      notice = "... (diff truncated at " + MAX_DIFF_CHARS + " char limit)";
    } else if (truncatedCount > 0 && clippedLineCount > 0) {
      notice =
        "... (" +
        truncatedCount +
        " more " +
        (truncatedCount === 1 ? "line" : "lines") +
        " truncated; " +
        clippedLineCount +
        " long " +
        (clippedLineCount === 1 ? "line" : "lines") +
        " clipped)";
    } else if (truncatedCount > 0) {
      notice =
        "... (" +
        truncatedCount +
        " more " +
        (truncatedCount === 1 ? "line" : "lines") +
        " truncated)";
    } else {
      notice =
        "... (" +
        clippedLineCount +
        " long " +
        (clippedLineCount === 1 ? "line" : "lines") +
        " clipped at " +
        MAX_DIFF_LINE_CHARS +
        " chars)";
    }
    parts.push('<span class="diff-line diff-meta diff-truncated">' + notice + "</span>");
  }

  return '<pre class="diff-block"><code>' + parts.join("") + "</code></pre>";
}

return {
  renderSafeMarkdown: renderSafeMarkdown,
  renderSafeDiff: renderSafeDiff,
};`;

interface PeekfeedMarkdownApi {
  renderSafeMarkdown: (markdown: string) => string;
  renderSafeDiff: (diffPatch: string) => string;
}

const runtimeImpl = new Function(CORE_IMPL_SOURCE)() as PeekfeedMarkdownApi;

export function renderSafeMarkdown(markdown: string): string {
  return runtimeImpl.renderSafeMarkdown(markdown);
}

export function renderSafeDiff(diffPatch: string): string {
  return runtimeImpl.renderSafeDiff(diffPatch);
}

export const BROWSER_MARKDOWN_SCRIPT: string =
  `(function (root) {\n` +
  `"use strict";\n` +
  `var api = (function () {\n` +
  `${CORE_IMPL_SOURCE}\n` +
  `})();\n` +
  `root.peekfeedMarkdown = api;\n` +
  `})(typeof window !== "undefined" ? window : globalThis);`;

export const MARKDOWN_CSS: string = `
.md-body {
  color: var(--text, #F2F4F8);
  font-family: var(--font, -apple-system, BlinkMacSystemFont, "SF Pro Text", "Inter", sans-serif);
  font-size: 14.5px;
  line-height: 1.72;
  white-space: normal;
  word-break: break-word;
}
.md-body > :first-child {
  margin-top: 0;
}
.md-body > :last-child {
  margin-bottom: 0;
}
.md-body p {
  margin: 0 0 11px;
}
.md-body h1,
.md-body h2,
.md-body h3,
.md-body h4,
.md-body h5,
.md-body h6 {
  margin: 18px 0 8px;
  font-weight: 600;
  letter-spacing: -0.02em;
  line-height: 1.35;
  color: var(--text, #F2F4F8);
}
.md-body h1 {
  font-size: 1.28em;
  padding-bottom: 5px;
  border-bottom: 1px solid var(--line, rgba(255, 255, 255, 0.068));
}
.md-body h2 {
  font-size: 1.15em;
  padding-bottom: 4px;
  border-bottom: 1px solid var(--line, rgba(255, 255, 255, 0.068));
}
.md-body h3 {
  font-size: 1.05em;
}
.md-body h4,
.md-body h5,
.md-body h6 {
  font-size: 0.96em;
  color: var(--text-2, #9AA1AE);
}
.md-body strong {
  font-weight: 600;
  color: var(--text, #F2F4F8);
}
.md-body em {
  font-style: italic;
}
.md-body del {
  color: var(--text-3, #5C6370);
  text-decoration: line-through;
}
.md-body hr {
  border: 0;
  border-top: 1px solid var(--line-strong, rgba(255, 255, 255, 0.13));
  margin: 16px 0;
}
.md-body code {
  font-family: var(--mono, "SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace);
  font-size: 0.87em;
  padding: 1.5px 5.5px;
  border-radius: 5px;
  background: var(--surface-2, #171A21);
  border: 1px solid var(--line, rgba(255, 255, 255, 0.068));
  color: #E2E8F0;
}
.md-body a {
  color: #93C5FD;
  text-decoration: none;
  border-bottom: 1px solid rgba(147, 197, 253, 0.32);
  transition: color 0.15s ease, border-color 0.15s ease;
}
.md-body a:hover {
  color: #BFDBFE;
  border-bottom-color: rgba(191, 219, 254, 0.72);
}
.md-body .md-link-plain {
  color: var(--text-2, #9AA1AE);
  font-family: var(--mono, "SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace);
  font-size: 0.9em;
  padding: 1px 5px;
  border-radius: 4px;
  background: rgba(255, 255, 255, 0.04);
  border: 1px solid var(--line, rgba(255, 255, 255, 0.068));
}
.md-body ul,
.md-body ol {
  margin: 0 0 11px;
  padding-left: 20px;
}
.md-body li {
  margin: 3px 0;
}
.md-body li > ul,
.md-body li > ol {
  margin: 4px 0 4px;
}
.md-body blockquote {
  margin: 0 0 12px;
  padding: 6px 13px;
  border-left: 2.5px solid var(--line-strong, rgba(255, 255, 255, 0.13));
  background: rgba(255, 255, 255, 0.022);
  border-radius: 0 8px 8px 0;
  color: var(--text-2, #9AA1AE);
}
.md-body blockquote > :first-child {
  margin-top: 0;
}
.md-body blockquote > :last-child {
  margin-bottom: 0;
}
.md-code-wrap {
  margin: 12px 0;
  border-radius: 10px;
  overflow: hidden;
  background: var(--surface, #111318);
  border: 1px solid var(--line, rgba(255, 255, 255, 0.068));
  box-shadow: var(--specular, inset 0 1px 0 rgba(255, 255, 255, 0.05));
}
.md-code-head {
  display: flex;
  align-items: center;
  justify-content: space-between;
  gap: 8px;
  padding: 6px 11px;
  background: rgba(255, 255, 255, 0.025);
  border-bottom: 1px solid var(--line, rgba(255, 255, 255, 0.068));
}
.md-code-lang {
  font-family: var(--mono, "SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace);
  font-size: 10.5px;
  letter-spacing: 0.04em;
  text-transform: lowercase;
  color: var(--text-3, #5C6370);
}
.md-copy-btn {
  appearance: none;
  border: 1px solid var(--line, rgba(255, 255, 255, 0.068));
  background: var(--surface-2, #171A21);
  color: var(--text-2, #9AA1AE);
  font-family: var(--mono, "SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace);
  font-size: 10.5px;
  line-height: 1;
  padding: 4px 8px;
  border-radius: 6px;
  cursor: pointer;
  transition: color 0.14s ease, border-color 0.14s ease, background 0.14s ease;
}
.md-copy-btn:hover {
  color: var(--text, #F2F4F8);
  border-color: var(--line-strong, rgba(255, 255, 255, 0.13));
  background: rgba(255, 255, 255, 0.06);
}
.md-copy-btn:active {
  transform: translateY(0.5px);
}
.md-code-pre {
  margin: 0;
  padding: 12px 13px;
  overflow-x: auto;
  background: transparent;
  font-family: var(--mono, "SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace);
  font-size: 12.2px;
  line-height: 1.58;
  white-space: pre;
}
.md-body .md-code-pre code {
  padding: 0;
  border: 0;
  border-radius: 0;
  background: transparent;
  font-size: inherit;
  color: var(--text, #F2F4F8);
}
.md-table-wrap {
  margin: 12px 0;
  overflow-x: auto;
  border-radius: 9px;
  border: 1px solid var(--line, rgba(255, 255, 255, 0.068));
  background: var(--surface, #111318);
}
.md-body table {
  width: 100%;
  border-collapse: collapse;
  font-size: 13px;
  line-height: 1.5;
}
.md-body th,
.md-body td {
  padding: 7px 11px;
  text-align: left;
  border-bottom: 1px solid var(--line, rgba(255, 255, 255, 0.068));
}
.md-body th {
  font-weight: 600;
  font-size: 12px;
  color: var(--text-2, #9AA1AE);
  background: rgba(255, 255, 255, 0.025);
}
.md-body tbody tr:last-child td {
  border-bottom: 0;
}
.md-body .md-align-left {
  text-align: left;
}
.md-body .md-align-center {
  text-align: center;
}
.md-body .md-align-right {
  text-align: right;
}
.diff-block {
  margin: 10px 0;
  padding: 8px 0;
  overflow-x: auto;
  border-radius: 10px;
  background: var(--surface, #111318);
  border: 1px solid var(--line, rgba(255, 255, 255, 0.068));
  box-shadow: var(--specular, inset 0 1px 0 rgba(255, 255, 255, 0.05));
  font-family: var(--mono, "SF Mono", "JetBrains Mono", ui-monospace, Menlo, monospace);
  font-size: 12px;
  line-height: 1.55;
  white-space: pre;
}
.diff-block code {
  display: block;
  min-width: max-content;
  font-family: inherit;
  background: transparent;
  border: 0;
  padding: 0;
}
.diff-line {
  display: block;
  padding: 0 12px;
  min-height: 1.55em;
}
.diff-add {
  background: rgba(52, 211, 153, 0.12);
  color: #6EE7B7;
}
.diff-del {
  background: rgba(248, 113, 113, 0.12);
  color: #FCA5A5;
}
.diff-hunk {
  background: rgba(96, 165, 250, 0.1);
  color: #93C5FD;
}
.diff-meta {
  color: var(--text-3, #5C6370);
}
.diff-ctx {
  color: var(--text-2, #9AA1AE);
}
.diff-truncated {
  margin-top: 4px;
  padding-top: 5px;
  border-top: 1px dashed var(--line-strong, rgba(255, 255, 255, 0.13));
  font-style: italic;
}
`;
