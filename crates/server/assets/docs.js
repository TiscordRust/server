/* Self-hosted Tiscord OpenAPI 3.1 Explorer — strict CSP safe (zero innerHTML, zero CDN) */
(() => {
  "use strict";

  const root = document.getElementById("explorer");
  if (!root) return;

  function el(tag, text, cls) {
    const n = document.createElement(tag);
    if (text != null) n.textContent = String(text);
    if (cls) n.className = cls;
    return n;
  }

  const METHODS = ["all", "get", "post", "put", "patch", "delete"];
  let spec = null;
  let endpoints = [];
  let activeMethod = "all";
  let activeTag = "all";
  let query = "";

  function buildCurl(ep) {
    const origin = window.location.origin;
    const path = "/api/v1" + ep.path.replaceAll(/\{([^}]+)\}/g, "<$1>");
    const parts = [`curl -X ${ep.method.toUpperCase()} "${origin}${path}"`];
    if (ep.auth) parts.push('  -H "Authorization: Bearer <TOKEN>"');
    if (ep.method === "post" || ep.method === "put" || ep.method === "patch") {
      parts.push('  -H "Content-Type: application/json"', "  -d '{}'");
    }
    return parts.join(" \\\n");
  }

  function render() {
    root.replaceChildren();
    if (!spec) return;

    const info = spec.info || {};
    const head = el("header", null, "doc-head");
    const left = el("div", null, "doc-title");
    const titleRow = el("div", null, "row-wrap");
    titleRow.append(
      el("h1", info.title || "Tiscord API"),
      el("span", "OpenAPI " + (spec.openapi || "3.1.0"), "badge indigo"),
      el("span", "v" + (info.version || "1"), "badge"),
      el("span", endpoints.length + " operations", "badge ok"),
    );
    const sub = el("p", "Every public endpoint is mounted under /api/v1/* and /api/*. Error responses include error, code, and X-Request-Id.", "muted");
    left.append(titleRow, sub);

    const jsonLink = el("a", "Download openapi.json", "btn");
    jsonLink.href = "/api/v1/openapi.json";
    jsonLink.target = "_blank";
    jsonLink.rel = "noopener noreferrer";
    head.append(left, jsonLink);
    root.append(head);

    // Filter controls
    const controls = el("section", null, "controls");
    const search = el("input");
    search.type = "search";
    search.setAttribute("aria-label", "Filter endpoints");
    search.placeholder = "Filter by path, summary, or tag (e.g. /guilds, auth, voice, e2ee)...";
    search.value = query;
    search.oninput = () => {
      query = search.value;
      renderList();
    };

    const methodBar = el("div", null, "pill-bar");
    for (const m of METHODS) {
      const b = el("button", m === "all" ? "ALL" : m.toUpperCase(), "chip" + (activeMethod === m ? " active" : "") + (m !== "all" ? " m-" + m : ""));
      b.type = "button";
      b.onclick = () => {
        activeMethod = m;
        for (const x of methodBar.children) x.classList.remove("active");
        b.classList.add("active");
        renderList();
      };
      methodBar.append(b);
    }

    const tags = ["all", ...Array.from(new Set(endpoints.map(e => e.tag))).sort()];
    const tagSel = el("select");
    tagSel.setAttribute("aria-label", "Filter by tag");
    for (const tg of tags) {
      const opt = new Option(tg === "all" ? "All tags (" + (tags.length - 1) + ")" : tg, tg);
      if (tg === activeTag) opt.selected = true;
      tagSel.add(opt);
    }
    tagSel.onchange = () => {
      activeTag = tagSel.value;
      renderList();
    };

    controls.append(search, tagSel, methodBar);
    root.append(controls);

    const listHost = el("section", null, "ep-list");
    root.append(listHost);

    // Schemas disclosure
    const schemas = spec.components?.schemas || {};
    const schemaNames = Object.keys(schemas);
    if (schemaNames.length) {
      const sec = el("details", null, "schema-box");
      sec.append(el("summary", "Component Schemas (" + schemaNames.length + ")"));
      const wrap = el("div", null, "schema-grid");
      for (const name of schemaNames) {
        const box = el("details", null, "schema-item");
        box.append(el("summary", name), el("pre", JSON.stringify(schemas[name], null, 2)));
        wrap.append(box);
      }
      sec.append(wrap);
      root.append(sec);
    }

    function renderList() {
      listHost.replaceChildren();
      const q = query.trim().toLowerCase();
      const filtered = endpoints.filter(ep => {
        if (activeMethod !== "all" && ep.method !== activeMethod) return false;
        if (activeTag !== "all" && ep.tag !== activeTag) return false;
        if (!q) return true;
        return ep.path.toLowerCase().includes(q)
          || ep.summary.toLowerCase().includes(q)
          || ep.tag.toLowerCase().includes(q)
          || ep.method.includes(q);
      });

      listHost.append(el("p", "Showing " + filtered.length + " of " + endpoints.length + " operations", "muted count-line"));
      if (!filtered.length) {
        listHost.append(el("div", "No matching endpoints.", "empty"));
        return;
      }

      const grouped = new Map();
      for (const ep of filtered) {
        if (!grouped.has(ep.tag)) grouped.set(ep.tag, []);
        grouped.get(ep.tag).push(ep);
      }

      for (const [tag, items] of grouped) {
        const grp = el("div", null, "tag-group");
        const gHead = el("div", null, "tag-head");
        gHead.append(el("h2", tag), el("span", String(items.length), "badge"));
        grp.append(gHead);

        for (const ep of items) {
          const item = el("details", null, "ep");
          const sum = el("summary", null, "ep-sum");
          sum.append(
            el("span", ep.method.toUpperCase(), "verb m-" + ep.method),
            el("code", ep.path, "ep-path"),
            el("span", ep.summary, "ep-desc"),
            ...(ep.auth ? [el("span", "Bearer", "badge warn")] : [el("span", "Public", "badge ok")]),
          );
          item.append(sum);

          const body = el("div", null, "ep-body");
          const respEntries = Object.entries(ep.responses || {});
          if (respEntries.length) {
            const rWrap = el("div", null, "resp-list");
            rWrap.append(el("strong", "Responses"));
            for (const [code, r] of respEntries) {
              const line = el("div", null, "resp-row");
              const tone = code.startsWith("2") ? "ok" : (code.startsWith("4") ? "warn" : "bad");
              line.append(el("span", code, "badge " + tone), el("span", r.description || "", "muted"));
              rWrap.append(line);
            }
            body.append(rWrap);
          }

          const curlText = buildCurl(ep);
          const curlHead = el("div", null, "curl-head");
          curlHead.append(el("strong", "Example cURL"));
          const copyBtn = el("button", "Copy cURL", "btn-sm");
          copyBtn.type = "button";
          copyBtn.onclick = async () => {
            try {
              await navigator.clipboard.writeText(curlText);
              copyBtn.textContent = "Copied!";
              setTimeout(() => { copyBtn.textContent = "Copy cURL"; }, 1800);
            } catch {
              copyBtn.textContent = "Copy failed";
            }
          };
          curlHead.append(copyBtn);
          body.append(curlHead, el("pre", curlText));
          item.append(body);
          grp.append(item);
        }
        listHost.append(grp);
      }
    }

    renderList();
  }

  fetch("/api/v1/openapi.json")
    .then(r => {
      if (!r.ok) throw new Error("HTTP " + r.status);
      return r.json();
    })
    .then(doc => {
      spec = doc;
      endpoints = [];
      for (const [path, methods] of Object.entries(doc.paths || {})) {
        for (const [method, meta] of Object.entries(methods || {})) {
          if (!METHODS.includes(method.toLowerCase())) continue;
          endpoints.push({
            path,
            method: method.toLowerCase(),
            tag: (meta.tags && meta.tags[0]) || "General",
            summary: meta.summary || "",
            auth: Array.isArray(meta.security) && meta.security.length > 0,
            responses: meta.responses || {},
          });
        }
      }
      render();
    })
    .catch(err => {
      root.replaceChildren(el("p", "Failed to load /api/v1/openapi.json: " + err.message, "muted"));
    });
})();
