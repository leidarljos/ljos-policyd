(function () {
  "use strict";
  if (typeof navigator === "undefined" || !navigator.modelContext || typeof navigator.modelContext.registerTool !== "function") {
    return;
  }
  var mc = navigator.modelContext;
  var base = "/ljos-policyd/";
  try {
    mc.registerTool({
      name: "ljos_policyd_get_page_context",
      description: "Return title, canonical URL, meta description, and top headings for the current ljos-policyd documentation page.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true, idempotentHint: true },
      execute: function () {
        var canonical = document.querySelector('link[rel="canonical"]');
        var desc = document.querySelector('meta[name="description"]');
        var headings = Array.prototype.slice.call(document.querySelectorAll("h1, h2, h3")).slice(0, 24).map(function (h) {
          return { level: h.tagName.toLowerCase(), id: h.id || "", text: (h.textContent || "").trim() };
        });
        return {
          title: document.title,
          url: canonical ? canonical.href : window.location.href,
          description: desc ? desc.content : "",
          headings: headings
        };
      }
    });
    mc.registerTool({
      name: "ljos_policyd_search_docs",
      description: "Navigate to the ljos-policyd documentation search page for a query.",
      inputSchema: {
        type: "object",
        properties: { query: { type: "string", description: "Search query text" } },
        required: ["query"],
        additionalProperties: false
      },
      annotations: { readOnlyHint: true },
      execute: function (args) {
        var q = String((args && args.query) || "").trim();
        var target = base + "search.html?q=" + encodeURIComponent(q);
        window.location.assign(target);
        return { navigated: target };
      }
    });
    mc.registerTool({
      name: "ljos_policyd_open_doc_summary",
      description: "Fetch the ljos-policyd Markdown documentation summary.",
      inputSchema: { type: "object", properties: {}, additionalProperties: false },
      annotations: { readOnlyHint: true, idempotentHint: true },
      execute: function () {
        return fetch(base + "llms.txt").then(function (r) { return r.text(); }).then(function (text) {
          return { url: base + "llms.txt", markdown: text };
        });
      }
    });
  } catch (_err) {
    /* Ignore duplicate or unsupported WebMCP registration. */
  }
})();
