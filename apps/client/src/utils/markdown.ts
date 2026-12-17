/**
 * 模块职责: 安全渲染 CommonMark / GFM 聊天子集（标题、粗体、行内代码、代码块与一键复制、列表、引用与 https 链接）。
 * 关键依赖: 无外部依赖，纯浏览器原生 DOM/字符串转义。
 * 安全不变量: 严格先转义全部 HTML 特殊字符，绝不执行内嵌 HTML 或 javascript: 伪协议，彻底阻断 XSS。
 */

/**
 * 对任意用户输入文本执行严格 HTML 实体转义。
 */
export function escapeHtml(raw: string): string {
  return raw
    .replaceAll("&", "&amp;")
    .replaceAll("<", "&lt;")
    .replaceAll(">", "&gt;")
    .replaceAll('"', "&quot;")
    .replaceAll("'", "&#39;");
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function renderInline(escapedLine: string, mentionLabels: readonly string[] = []): string {
  let out = escapedLine;
  const labels = mentionLabels.filter((label) => label.trim().length > 0);
  if (labels.length > 0) {
    const sortedLabels = [...labels].sort((a, b) => b.length - a.length).map(escapeRegExp);
    out = out.replace(
      new RegExp(`@(?:${sortedLabels.join("|")})`, "g"),
      '<span class="mention-token">$&</span>',
    );
  }
  // 行内代码
  out = out.replace(/`([^`\n]+)`/g, '<code class="md-inline-code">$1</code>');
  // 粗体
  out = out.replace(/\*\*([^*\n]+)\*\*/g, "<strong>$1</strong>");
  // 斜体
  out = out.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,!?:;]|$)/g, "$1<em>$2</em>");
  // 仅允许 http/https 安全外链
  out = out.replace(
    /\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g,
    '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>',
  );
  return out;
}

/**
 * 将消息纯文本安全渲染为受控 HTML 片段（附带代码块语言标识与一键复制按钮）。
 */
export function renderSafeMarkdown(raw: string, mentionLabels: readonly string[] = []): string {
  const lines = raw.replaceAll("\r\n", "\n").split("\n");
  const blocks: string[] = [];
  let inCode = false;
  let codeLang = "";
  let codeLines: string[] = [];
  let listItems: string[] = [];

  const flushList = (): void => {
    if (listItems.length > 0) {
      blocks.push(`<ul class="md-list">${listItems.join("")}</ul>`);
      listItems = [];
    }
  };

  for (const line of lines) {
    const fence = line.match(/^```([a-zA-Z0-9_+-]*)\s*$/);
    if (fence) {
      flushList();
      if (!inCode) {
        inCode = true;
        codeLang = fence[1] || "text";
        codeLines = [];
      } else {
        const rawCode = codeLines.join("\n");
        const safeCode = escapeHtml(rawCode);
        const safeLang = escapeHtml(codeLang);
        blocks.push(
          `<div class="md-code-block">` +
            `<div class="md-code-head">` +
            `<span class="md-code-lang">${safeLang}</span>` +
            `<button type="button" class="md-copy-btn" data-copy-code="${escapeHtml(encodeURIComponent(rawCode))}">复制代码</button>` +
            `</div>` +
            `<pre><code>${safeCode}</code></pre>` +
            `</div>`,
        );
        inCode = false;
        codeLang = "";
        codeLines = [];
      }
      continue;
    }

    if (inCode) {
      codeLines.push(line);
      continue;
    }

    const trimmed = line.trim();
    if (!trimmed) {
      flushList();
      continue;
    }

    const listMatch = line.match(/^\s*[-*]\s+(.+)$/);
    if (listMatch) {
      listItems.push(`<li>${renderInline(escapeHtml(listMatch[1]), mentionLabels)}</li>`);
      continue;
    }
    flushList();

    const quoteMatch = line.match(/^>\s?(.*)$/);
    if (quoteMatch) {
      blocks.push(
        `<blockquote class="md-quote">${renderInline(escapeHtml(quoteMatch[1]), mentionLabels)}</blockquote>`,
      );
      continue;
    }

    const headingMatch = line.match(/^(#{1,3})\s+(.+)$/);
    if (headingMatch) {
      const level = Math.min(headingMatch[1].length + 2, 5);
      blocks.push(
        `<h${level} class="md-heading">${renderInline(escapeHtml(headingMatch[2]), mentionLabels)}</h${level}>`,
      );
      continue;
    }

    blocks.push(`<p class="md-p">${renderInline(escapeHtml(line), mentionLabels)}</p>`);
  }

  if (inCode && codeLines.length > 0) {
    blocks.push(`<pre class="md-code-fallback"><code>${escapeHtml(codeLines.join("\n"))}</code></pre>`);
  }
  flushList();

  return blocks.join("");
}
