// Sussus web UI. No inline script anywhere: the Content-Security-Policy forbids it.
"use strict";

function modeToggle() {
  const form = document.getElementById("new-scan");
  if (!form) return;
  const update = () => {
    const mode = form.querySelector('input[name="mode"]:checked');
    const agreement = mode && mode.value === "agreement";
    form.querySelectorAll('[data-show-for="agreement"]').forEach((el) => {
      el.hidden = !agreement;
      el.querySelectorAll("input").forEach((input) => {
        if (input.type !== "checkbox") input.required = agreement && input.name !== "auth_role";
      });
    });
    const custom = form.querySelector('input[name="window"]:checked');
    const isCustom = custom && custom.value === "custom";
    form.querySelectorAll('input[name="window_start"], input[name="window_end"]').forEach((el) => {
      el.disabled = !isCustom;
      el.required = isCustom;
    });
    const hours = form.querySelector('input[name="window_hours"]');
    if (hours) hours.disabled = isCustom;
  };
  form.addEventListener("change", update);
  update();
}

function confirmButtons() {
  document.querySelectorAll("input[data-expect]").forEach((input) => {
    const form = input.form;
    const button = form && form.querySelector("[data-confirm-button]");
    if (!button) return;
    const required = Array.from(form.querySelectorAll("[data-confirm-require]"));
    const update = () => {
      button.disabled =
        input.value.trim() !== input.dataset.expect || required.some((box) => !box.checked);
    };
    input.addEventListener("input", update);
    required.forEach((box) => box.addEventListener("change", update));
    update();
  });
  document.querySelectorAll("[data-back]").forEach((link) => {
    link.addEventListener("click", (event) => {
      if (history.length > 1) {
        event.preventDefault();
        history.back();
      }
    });
  });
}

function selectAll() {
  document.querySelectorAll("[data-group]").forEach((group) => {
    const all = group.querySelector("[data-select-all]");
    const boxes = Array.from(group.querySelectorAll('input[name="check"]'));
    const sync = () => {
      const checked = boxes.filter((b) => b.checked).length;
      all.checked = checked === boxes.length;
      all.indeterminate = checked > 0 && checked < boxes.length;
    };
    all.addEventListener("change", () => {
      boxes.forEach((b) => { b.checked = all.checked; });
      sync();
    });
    boxes.forEach((b) => b.addEventListener("change", sync));
    sync();
  });
}

function renderHosts(container, hosts, emptyText, labels = {}) {
  container.replaceChildren();
  if (!hosts.length) {
    const p = document.createElement("p");
    p.className = "muted";
    p.textContent = emptyText;
    container.append(p);
    return;
  }
  for (const host of hosts) {
    const div = document.createElement("div");
    div.className = "host";
    const name = document.createElement("strong");
    name.className = "mono";
    name.textContent = host.address;
    div.append(name);
    if (host.hostnames.length) {
      const span = document.createElement("span");
      span.className = "muted";
      span.textContent = " (" + host.hostnames.join(", ") + ")";
      div.append(span);
    }
    if (!host.complete) {
      const badge = document.createElement("span");
      badge.className = "badge-warn";
      badge.textContent = labels.incomplete || "port scan not complete";
      const why = document.createElement("span");
      why.className = "small muted";
      why.textContent = " " + (host.note || "");
      div.append(" ", badge, why);
    }
    const list = document.createElement("ul");
    list.className = "tight small mono";
    for (const s of host.services) {
      const li = document.createElement("li");
      li.textContent = `${s.port}/${s.proto} ${s.name} ${s.product}`;
      list.append(li);
    }
    div.append(list);
    container.append(div);
  }
}

function progressPolling() {
  const root = document.getElementById("progress");
  if (!root || root.dataset.running !== "yes") return;
  const labels = JSON.parse(root.dataset.labels || "{}");
  let status = null;
  const tick = async () => {
    let data;
    try {
      const response = await fetch(root.dataset.url, { credentials: "same-origin", cache: "no-store" });
      if (!response.ok) throw new Error(String(response.status));
      data = await response.json();
    } catch (err) {
      setTimeout(tick, 4000);
      return;
    }
    if (status === null) status = data.status;
    if (!data.running || data.status !== status) {
      window.location.reload();
      return;
    }
    for (const [name, stage] of Object.entries(data.stages)) {
      const row = root.querySelector(`[data-stage="${name}"]`);
      if (!row) continue;
      const bar = row.querySelector("progress");
      bar.max = stage.total || 1;
      bar.value = stage.done;
      row.querySelector("[data-count]").textContent =
        stage.unit === "ports"
          ? `${stage.done}/${stage.total} ${labels.ports_unit || "ports"} · ${stage.hosts_done}/${stage.hosts_total} ${labels.hosts_unit || "hosts"}`
          : `${stage.done}/${stage.total}`;
      row.classList.toggle("current", data.stage === name);
    }
    for (const [sev, n] of Object.entries(data.findings)) {
      const el = root.querySelector(`[data-sev="${sev}"]`);
      if (el) el.textContent = String(n);
    }
    const hosts = root.querySelector('[data-field="hosts"]');
    if (hosts) renderHosts(hosts, data.hosts, labels.no_hosts || "", labels);
    setTimeout(tick, 2000);
  };
  tick();
}

document.addEventListener("DOMContentLoaded", () => {
  modeToggle();
  confirmButtons();
  selectAll();
  progressPolling();
});
