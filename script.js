(function () {
  const OUTCOMES = {
    "office-encoded-powershell-001": {
      label: "Live alert",
      kind: "live",
      detail: "Fired on live activity."
    },
    "local-host-enumeration-002": {
      label: "Live alert",
      kind: "live",
      detail: "Fired on live activity."
    },
    "persistence-creation-004": {
      label: "Test alert",
      kind: "test",
      detail: "Fired on a dummy persistence test. Not part of the intrusion path."
    },
    "kerberoasting-005": {
      label: "Live alert",
      kind: "live",
      detail: "Fired on live activity. The evidence gallery includes the alert."
    },
    "domain-enumeration-003": {
      label: "Live alert",
      kind: "live",
      detail: "Fired on live activity. The retained alert shows net1.exe user /domain."
    },
    "staging-archive-006": {
      label: "Silent",
      kind: "silent",
      detail: "Stayed silent. The Windows archive and encode activity this rule watches did not occur."
    }
  };

  const ACTIVE_START = "2026-12-10 19:05:15";
  const ACTIVE_END = "2026-12-10 19:20:29";

  const matrixLabels = {
    all: "techniques",
    detected: "detected techniques",
    gaps: "gaps and blind spots",
    failed: "failed attempts and rule-validation techniques"
  };

  const timelineLabels = {
    all: "rows",
    pre: "pre-window setup rows",
    active: "rows in the active intrusion window, 19:05:15–19:20:29 UTC"
  };

  let matrixRows = [];
  let timelineRows = [];

  document.addEventListener("DOMContentLoaded", () => {
    initLightbox();
    wirePills(document.getElementById("matrix-pills"), applyMatrix);
    wirePills(document.getElementById("timeline-pills"), applyTimeline);
    window.addEventListener("beforeprint", () => {
      document.querySelectorAll("details").forEach((item) => {
        item.open = true;
      });
      applyMatrix("all");
      applyTimeline("all");
    });
    loadMatrix();
    loadRules();
    loadTimeline();
  });

  function attackHref(id) {
    const parts = String(id).split(".");
    if (parts.length === 2) {
      return "https://attack.mitre.org/techniques/" + parts[0] + "/" + parts[1] + "/";
    }
    return "https://attack.mitre.org/techniques/" + id + "/";
  }

  function wirePills(container, onChange) {
    if (!container) return;
    container.querySelectorAll("button").forEach((btn) => {
      btn.addEventListener("click", () => onChange(btn.dataset.filter));
    });
  }

  function syncPills(container, filter) {
    if (!container) return;
    container.querySelectorAll("button").forEach((btn) => {
      btn.setAttribute("aria-pressed", btn.dataset.filter === filter ? "true" : "false");
    });
  }

  function showError(el, message, href, label) {
    el.replaceChildren();
    const p = document.createElement("p");
    p.className = "error";
    p.textContent = message + " ";
    if (href) {
      const a = document.createElement("a");
      a.href = href;
      a.textContent = label;
      p.append(a);
    }
    el.append(p);
  }

  function matches(status, filter) {
    if (filter === "all") return true;
    if (filter === "detected") return status === "detected";
    if (filter === "gaps") return status === "gap" || status === "blind";
    if (filter === "failed") return status === "failed" || status === "tested";
    return true;
  }

  function applyMatrix(filter) {
    syncPills(document.getElementById("matrix-pills"), filter);
    let shown = 0;
    matrixRows.forEach((row) => {
      const on = matches(row.dataset.status, filter);
      row.hidden = !on;
      if (on) shown += 1;
    });
    const count = document.getElementById("matrix-count");
    if (count) {
      const noun = matrixLabels[filter] || "techniques";
      count.textContent = shown === 1 ? "Showing 1 " + noun.replace(/s$/, "") + "." : "Showing " + shown + " " + noun + ".";
    }
  }

  function applyTimeline(filter) {
    syncPills(document.getElementById("timeline-pills"), filter);
    let shown = 0;
    timelineRows.forEach((row) => {
      const on = filter === "all" || row.dataset.bucket === filter;
      row.hidden = !on;
      if (on) shown += 1;
    });
    const count = document.getElementById("timeline-count");
    if (count) {
      const noun = timelineLabels[filter] || "rows";
      count.textContent = "Showing " + shown + " " + noun + ".";
    }
  }

  async function loadMatrix() {
    const body = document.getElementById("matrix-body");
    try {
      const res = await fetch("data/matrix.json");
      if (!res.ok) throw new Error(String(res.status));
      const data = await res.json();
      const techniques = data.techniques || [];
      body.replaceChildren();
      techniques.forEach((item) => body.append(renderTechnique(item)));
      matrixRows = [...body.querySelectorAll("tr")];
      applyMatrix("all");
    } catch (err) {
      showError(body.parentElement, "The technique matrix did not load.", "data/matrix.json", "Open matrix.json");
    }
  }

  function renderTechnique(item) {
    const tr = document.createElement("tr");
    tr.dataset.status = item.status;

    const tech = document.createElement("td");
    const link = document.createElement("a");
    link.className = "tech-id";
    link.href = attackHref(item.id);
    link.target = "_blank";
    link.rel = "noopener noreferrer";
    link.textContent = item.id;
    const name = document.createElement("span");
    name.className = "tech-name";
    name.textContent = item.name;
    const tactic = document.createElement("span");
    tactic.className = "tech-tactic";
    tactic.textContent = item.tactic;
    const badge = document.createElement("span");
    badge.className = "badge-label status-" + item.status;
    badge.textContent = item.badge;
    tech.append(link, name, tactic, badge);

    tr.append(tech, textCell(item.offense), textCell(item.soc), textCell(item.forensics));
    return tr;
  }

  function textCell(value) {
    const td = document.createElement("td");
    td.textContent = value;
    return td;
  }

  async function loadRules() {
    const mount = document.getElementById("rules");
    try {
      const res = await fetch("downloads/rules_export.ndjson");
      if (!res.ok) throw new Error(String(res.status));
      const rules = (await res.text())
        .trim()
        .split("\n")
        .map((line) => JSON.parse(line))
        .filter((rule) => rule && rule.query && rule.name);
      if (rules.length !== 6) throw new Error("expected 6 rules");
      renderRules(mount, rules);
    } catch (err) {
      showError(mount, "The rule export did not load.", "downloads/rules_export.ndjson", "Open rules_export.ndjson");
    }
  }

  function renderRules(mount, rules) {
    mount.replaceChildren();
    rules.forEach((rule) => mount.append(renderRule(rule)));
  }

  function renderRule(rule) {
    const outcome = OUTCOMES[rule.rule_id] || {
      label: "In export",
      kind: "silent",
      detail: "Included in the detection export."
    };
    const details = document.createElement("details");
    details.className = "rule";

    const summary = document.createElement("summary");
    const name = document.createElement("span");
    name.className = "rule-name";
    name.textContent = rule.name;
    const meta = document.createElement("span");
    meta.className = "rule-meta";
    const sev = document.createElement("span");
    sev.className = "sev-" + rule.severity;
    sev.textContent = rule.severity;
    const score = document.createElement("span");
    score.textContent = "risk " + rule.risk_score;
    const flag = document.createElement("span");
    flag.className = "outcome-" + outcome.kind;
    flag.textContent = outcome.label;
    meta.append(sev, score, flag);
    summary.append(name, meta);

    const body = document.createElement("div");
    body.className = "rule-body";

    const desc = document.createElement("p");
    desc.textContent = rule.description;
    const result = document.createElement("p");
    result.textContent = outcome.detail;
    const metaLine = document.createElement("p");
    metaLine.className = "meta-line";
    const indexes = Array.isArray(rule.index) ? rule.index.join(", ") : "";
    metaLine.textContent = [rule.rule_id, rule.language, indexes, "every " + rule.interval, rule.from + " to " + rule.to]
      .filter(Boolean)
      .join(" · ");

    const mapLabel = document.createElement("p");
    mapLabel.className = "guide-label";
    mapLabel.textContent = "ATT&CK";
    const guideLabel = document.createElement("p");
    guideLabel.className = "guide-label";
    guideLabel.textContent = "Analyst guide";
    const guide = document.createElement("p");
    guide.textContent = rule.note || "";

    const queryBlock = document.createElement("div");
    queryBlock.className = "query-block";
    const pre = document.createElement("pre");
    pre.className = "query";
    const code = document.createElement("code");
    code.textContent = rule.query;
    pre.append(code);
    queryBlock.append(copyButton(rule.query), pre);

    body.append(desc, result, metaLine, queryBlock, mapLabel, techniqueList(rule), guideLabel, guide);
    details.append(summary, body);
    return details;
  }

  function techniqueList(rule) {
    const ul = document.createElement("ul");
    ul.className = "attack-list";
    (rule.threat || []).forEach((block) => {
      (block.technique || []).forEach((tech) => {
        const subs = tech.subtechnique || [];
        const items = subs.length ? subs : [tech];
        items.forEach((item) => {
          const li = document.createElement("li");
          const a = document.createElement("a");
          a.href = attackHref(item.id);
          a.target = "_blank";
          a.rel = "noopener noreferrer";
          a.textContent = item.id + " " + item.name;
          li.append(a);
          ul.append(li);
        });
      });
    });
    return ul;
  }

  function copyWithCommand(text) {
    const area = document.createElement("textarea");
    area.value = text;
    area.setAttribute("readonly", "");
    area.style.position = "fixed";
    area.style.top = "0";
    area.style.left = "0";
    area.style.width = "1px";
    area.style.height = "1px";
    area.style.opacity = "0";
    document.body.append(area);
    area.focus();
    area.select();
    area.setSelectionRange(0, area.value.length);
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch (err) {
      ok = false;
    }
    area.remove();
    return ok;
  }

  function copyButton(text) {
    const btn = document.createElement("button");
    btn.type = "button";
    btn.className = "copy";
    btn.textContent = "Copy query";
    btn.addEventListener("click", async () => {
      const x = window.scrollX;
      const y = window.scrollY;
      let ok = copyWithCommand(text);
      if (!ok && navigator.clipboard && window.isSecureContext) {
        try {
          await navigator.clipboard.writeText(text);
          ok = true;
        } catch (err) {
          ok = false;
        }
      }
      window.scrollTo(x, y);
      btn.focus({ preventScroll: true });
      btn.textContent = ok ? "Copied" : "Copy failed";
      window.setTimeout(() => {
        btn.textContent = "Copy query";
      }, 1800);
    });
    return btn;
  }

  function parseCsv(text) {
    const rows = [];
    let row = [];
    let field = "";
    let quoted = false;
    const src = text.replace(/^\uFEFF/, "");
    for (let i = 0; i < src.length; i++) {
      const c = src[i];
      if (quoted) {
        if (c === '"') {
          if (src[i + 1] === '"') {
            field += '"';
            i += 1;
          } else {
            quoted = false;
          }
        } else {
          field += c;
        }
      } else if (c === '"') {
        quoted = true;
      } else if (c === ",") {
        row.push(field);
        field = "";
      } else if (c === "\n") {
        row.push(field);
        rows.push(row);
        row = [];
        field = "";
      } else if (c !== "\r") {
        field += c;
      }
    }
    if (field.length || row.length) {
      row.push(field);
      rows.push(row);
    }
    return rows.filter((cells) => cells.some((cell) => String(cell).trim() !== ""));
  }

  function bucket(timestamp) {
    return timestamp >= ACTIVE_START && timestamp <= ACTIVE_END ? "active" : "pre";
  }

  async function loadTimeline() {
    const body = document.getElementById("timeline-body");
    try {
      const res = await fetch("downloads/normalised_timeline.csv");
      if (!res.ok) throw new Error(String(res.status));
      const parsed = parseCsv(await res.text());
      const header = parsed[0];
      const index = Object.fromEntries(header.map((name, i) => [name, i]));
      body.replaceChildren();
      parsed.slice(1).forEach((cells) => {
        const timestamp = cells[index["Time (UTC)"]] || "";
        const tr = document.createElement("tr");
        tr.dataset.bucket = bucket(timestamp);
        ["Time (UTC)", "Host", "Source", "Event", "Path or User"].forEach((key) => {
          const td = document.createElement("td");
          if (key === "Time (UTC)") td.className = "time";
          if (key === "Source") td.className = "source";
          td.textContent = cells[index[key]] || "";
          tr.append(td);
        });
        body.append(tr);
      });
      timelineRows = [...body.querySelectorAll("tr")];
      applyTimeline("all");
    } catch (err) {
      showError(body.parentElement, "The timeline did not load.", "downloads/normalised_timeline.csv", "Open normalised_timeline.csv");
    }
  }

  function initLightbox() {
    const dialog = document.getElementById("lightbox");
    const img = document.getElementById("lightbox-img");
    const cap = document.getElementById("lightbox-caption");
    if (!dialog || !img || !cap) return;

    document.querySelectorAll(".shot").forEach((btn) => {
      btn.addEventListener("click", () => {
        const source = btn.querySelector("img");
        const caption = btn.closest("figure").querySelector("figcaption");
        img.src = source.currentSrc || source.src;
        img.alt = source.alt;
        const w = Number(source.getAttribute("width"));
        const h = Number(source.getAttribute("height"));
        if (w) img.width = w;
        if (h) img.height = h;
        cap.replaceChildren();
        caption.childNodes.forEach((node) => cap.append(node.cloneNode(true)));
        if (!dialog.open) dialog.showModal();
      });
    });

    dialog.addEventListener("click", (event) => {
      if (event.target === dialog) dialog.close();
    });
  }
})();
