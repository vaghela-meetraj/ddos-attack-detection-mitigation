// Spacious 1200x540 layout coordinates for the 6-Switch Multi-Path IoT Topology
const SWITCH_W = 92;
const SWITCH_H = 46;
const HOST_W = 176;
const HOST_H = 52;

const SWITCH_POS = {
  s1: { x: 350, y: 265 },
  s2: { x: 525, y: 125 },
  s3: { x: 700, y: 125 },
  s4: { x: 525, y: 405 },
  s5: { x: 700, y: 405 },
  s6: { x: 875, y: 265 },
};

const HOST_POS = {
  h_sensor1: { x: 112, y: 55 },
  h_sensor2: { x: 112, y: 140 },
  h_camera1: { x: 112, y: 225 },
  h_att1:    { x: 112, y: 315 },
  h_att2:    { x: 112, y: 400 },
  h_att3:    { x: 112, y: 485 },
  h3:        { x: 1088, y: 130 },
  h4:        { x: 1088, y: 265 },
  h_server:  { x: 1088, y: 400 },
};

const BENIGN_COLORS = ["#0ea5e9", "#10b981", "#8b5cf6", "#0284c7", "#14b8a6"];
const ATTACK_COLORS = ["#ef4444", "#f97316", "#e11d48"];

let actionEpoch = 0;

async function apiPost(url, payload) {
  actionEpoch += 1;
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload || {}),
  });
  const data = await res.json();
  if (!res.ok || data.ok === false) {
    alert(data.error || "Request failed");
  }
  await refreshState();
}

function svgEl(tag, attrs, text) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    el.setAttribute(k, String(v));
  }
  if (text !== undefined) el.textContent = text;
  return el;
}

function hostEdgePoint(h) {
  const hp = HOST_POS[h.name];
  if (!hp) return { x: 0, y: 0 };
  return {
    x: h.switch === "s1" ? hp.x + HOST_W / 2 : hp.x - HOST_W / 2,
    y: hp.y,
  };
}

function switchEdgePin(h) {
  const sp = SWITCH_POS[h.switch];
  if (!sp) return { x: 0, y: 0 };
  if (h.switch === "s1") {
    return { x: sp.x - SWITCH_W / 2, y: sp.y + (h.port - 3.5) * 6.5 };
  }
  return { x: sp.x + SWITCH_W / 2, y: sp.y + (h.port - 2) * 10 };
}

function buildFlowPoints(flow, hostMap) {
  const srcH = hostMap[flow.src_name];
  const dstH = hostMap[flow.dst_name];
  if (!srcH || !dstH || !srcH.active) return [];
  const pSrc = hostEdgePoint(srcH);
  const pSrcPin = switchEdgePin(srcH);
  const pDstPin = switchEdgePin(dstH);
  const pDst = hostEdgePoint(dstH);

  if (srcH.switch === dstH.switch) {
    const sw = SWITCH_POS[srcH.switch];
    return [pSrc, pSrcPin, sw, pDstPin, pDst];
  }
  if (srcH.switch === "s1" && dstH.switch === "s6") {
    return [pSrc, pSrcPin, SWITCH_POS.s1, SWITCH_POS.s2, SWITCH_POS.s3, SWITCH_POS.s6, pDstPin, pDst];
  }
  return [pSrc, pSrcPin, SWITCH_POS.s6, SWITCH_POS.s3, SWITCH_POS.s2, SWITCH_POS.s1, pDstPin, pDst];
}

function addArrowMarker(defs, id, color) {
  const marker = svgEl("marker", {
    id, viewBox: "0 0 10 10", refX: 8, refY: 5,
    markerWidth: 5.5, markerHeight: 5.5, orient: "auto-start-reverse",
  });
  marker.appendChild(svgEl("path", { d: "M 0 1.5 L 9 5 L 0 8.5 z", fill: color }));
  defs.appendChild(marker);
}

function renderTopology(state) {
  const svg = document.getElementById("topoSvg");
  svg.innerHTML = "";

  const util = state.utilization_pct || 0;
  const bottleneckColor = util >= 80 ? "#dc2626" : (util >= 60 ? "#d97706" : "#16a34a");
  const hostMap = {};
  state.hosts.forEach((h) => { hostMap[h.name] = h; });

  // Subtle background grid + directional arrow markers
  const defs = svgEl("defs", {});
  const pattern = svgEl("pattern", { id: "grid", width: 30, height: 30, patternUnits: "userSpaceOnUse" });
  pattern.appendChild(svgEl("path", { d: "M 30 0 L 0 0 0 30", fill: "none", stroke: "#f1f5f9", "stroke-width": 1 }));
  defs.appendChild(pattern);
  BENIGN_COLORS.forEach((c, i) => addArrowMarker(defs, `arrow-b-${i}`, c));
  ATTACK_COLORS.forEach((c, i) => addArrowMarker(defs, `arrow-a-${i}`, c));
  svg.appendChild(defs);
  svg.appendChild(svgEl("rect", { width: 1200, height: 540, fill: "url(#grid)" }));

  // 1. Alternate path base links (dashed, reserved)
  state.alternate_links.forEach(([a, b]) => {
    const p1 = SWITCH_POS[a];
    const p2 = SWITCH_POS[b];
    svg.appendChild(svgEl("line", {
      x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y,
      stroke: "#cbd5e1", "stroke-width": 3.5, "stroke-dasharray": "8,6",
    }));
  });
  svg.appendChild(svgEl("rect", { x: 498, y: 446, width: 228, height: 24, rx: 6, fill: "#f8fafc", stroke: "#cbd5e1" }));
  svg.appendChild(svgEl("text", {
    x: 612, y: 462, "text-anchor": "middle", fill: "#64748b", "font-size": 11, "font-weight": "600",
  }, "Alternate Path: s1-s4-s5-s6 (Reserved)"));

  // 2. Primary path base links
  state.primary_links.forEach(([a, b]) => {
    const p1 = SWITCH_POS[a];
    const p2 = SWITCH_POS[b];
    const isBottleneck = a === "s2" && b === "s3";
    svg.appendChild(svgEl("line", {
      x1: p1.x, y1: p1.y, x2: p2.x, y2: p2.y,
      stroke: isBottleneck ? bottleneckColor : "#475569",
      "stroke-width": isBottleneck ? 6.5 : 4.5,
      "stroke-linecap": "round",
    }));
    if (isBottleneck) {
      svg.appendChild(svgEl("rect", {
        x: 525, y: 42, width: 175, height: 36, rx: 8,
        fill: "#ffffff", stroke: bottleneckColor, "stroke-width": 2,
      }));
      svg.appendChild(svgEl("text", {
        x: 612, y: 58, "text-anchor": "middle", fill: "#0f172a", "font-size": 10.5, "font-weight": "700",
      }, "BOTTLENECK s2-eth2"));
      svg.appendChild(svgEl("text", {
        x: 612, y: 72, "text-anchor": "middle", fill: bottleneckColor, "font-size": 11.5, "font-weight": "700",
      }, `${util.toFixed(1)}% of ${state.capacity_mbps} Mbps`));
    }
  });

  // 3. Host-to-Switch base links (connect edge of host box to distinct vertical pin on switch edge)
  state.hosts.forEach((h) => {
    const ep = hostEdgePoint(h);
    const sp = switchEdgePin(h);
    const baseStroke = !h.active ? "#dc2626" : (h.protected ? "#2563eb" : "#16a34a");
    svg.appendChild(svgEl("line", {
      x1: ep.x, y1: ep.y, x2: sp.x, y2: sp.y,
      stroke: baseStroke,
      "stroke-width": 2.2,
      "stroke-dasharray": h.active ? "" : "6,5",
      opacity: h.active ? 0.85 : 0.75,
    }));
  });

  // 4. Animated dotted data/attack flows along exact traversed links
  const flowsToAnimate = (state.active_flows || []).filter((f) => {
    const sh = hostMap[f.src_name];
    return sh && sh.active && !f.flagged;
  });
  if (state.active_pattern && hostMap.h_sensor1 && hostMap.h_sensor1.active) {
    flowsToAnimate.push({
      src_name: "h_sensor1",
      dst_name: "h3",
      protocol: state.active_pattern.toUpperCase(),
      kind: "pattern",
      rate_mbps: (state.utilization_pct / 100.0) * state.capacity_mbps,
    });
  }

  flowsToAnimate.forEach((flow, idx) => {
    const pts = buildFlowPoints(flow, hostMap);
    if (pts.length < 2) return;
    const isAttack = flow.kind === "attack";
    const color = isAttack
      ? ATTACK_COLORS[idx % ATTACK_COLORS.length]
      : BENIGN_COLORS[idx % BENIGN_COLORS.length];
    const markerId = isAttack
      ? `arrow-a-${idx % ATTACK_COLORS.length}`
      : `arrow-b-${idx % BENIGN_COLORS.length}`;

    const offset = flowsToAnimate.length > 1 ? ((idx % 4) - 1.5) * 3.0 : 0;
    const d = pts.map((p, i) => `${i === 0 ? "M" : "L"} ${p.x} ${p.y + offset}`).join(" ");

    svg.appendChild(svgEl("path", {
      d,
      stroke: color,
      "stroke-width": isAttack ? 4.2 : 3.6,
      class: isAttack ? "flow-dots-attack" : "flow-dots",
      "marker-end": `url(#${markerId})`,
    }));

    const midX = 612;
    const midY = 160 + (idx % 3) * 18;
    svg.appendChild(svgEl("rect", {
      x: midX - 72, y: midY - 12, width: 144, height: 16, rx: 4,
      fill: "#ffffff", stroke: color, "stroke-width": 1.1,
    }));
    svg.appendChild(svgEl("text", {
      x: midX, y: midY - 1, "text-anchor": "middle", fill: color, "font-size": 9.5, "font-weight": "700",
    }, `${flow.src_name} -> ${flow.dst_name} (${flow.protocol})`));
  });

  // 5. Render Switch Nodes
  Object.entries(SWITCH_POS).forEach(([swId, p]) => {
    const isAlt = swId === "s4" || swId === "s5";
    svg.appendChild(svgEl("rect", {
      x: p.x - SWITCH_W / 2, y: p.y - SWITCH_H / 2, width: SWITCH_W, height: SWITCH_H, rx: 10,
      fill: isAlt ? "#f8fafc" : "#ffffff",
      stroke: isAlt ? "#94a3b8" : "#0f172a",
      "stroke-width": isAlt ? 2 : 2.6,
    }));
    svg.appendChild(svgEl("text", {
      x: p.x, y: p.y - 2, "text-anchor": "middle",
      fill: isAlt ? "#64748b" : "#0f172a", "font-size": 13.5, "font-weight": "700",
    }, swId));
    svg.appendChild(svgEl("text", {
      x: p.x, y: p.y + 14, "text-anchor": "middle",
      fill: "#64748b", "font-size": 9.5, "font-weight": "600",
    }, isAlt ? "OF1.3 Alt" : "OF1.3 Active"));
  });

  // 6. Render Host Device Cards (Active green -> Flagged Inactive red)
  state.hosts.forEach((h) => {
    const hp = HOST_POS[h.name];
    if (!hp) return;
    const bx = hp.x - HOST_W / 2;
    const by = hp.y - HOST_H / 2;
    const fill = !h.active ? "#fef2f2" : (h.protected ? "#eff6ff" : "#f0fdf4");
    const stroke = !h.active ? "#dc2626" : (h.protected ? "#2563eb" : "#16a34a");

    svg.appendChild(svgEl("rect", {
      x: bx, y: by, width: HOST_W, height: HOST_H, rx: 10,
      fill, stroke, "stroke-width": h.active ? 2 : 2.4,
      "stroke-dasharray": h.active ? "" : "5,3",
    }));

    svg.appendChild(svgEl("circle", {
      cx: bx + 14, cy: by + 17, r: 5,
      fill: !h.active ? "#dc2626" : (h.protected ? "#2563eb" : "#16a34a"),
    }));

    svg.appendChild(svgEl("text", {
      x: bx + 25, y: by + 21, "text-anchor": "start",
      fill: "#0f172a", "font-size": 12, "font-weight": "700",
    }, `${h.name} (${h.ip})`));

    const statusLine = !h.active
      ? "INACTIVE • FLAGGED DROP"
      : (h.tx_mbps > 0 ? `ACTIVE • TX ${h.tx_mbps.toFixed(2)} Mbps` : (h.protected ? "ACTIVE • PROTECTED" : "ACTIVE"));

    svg.appendChild(svgEl("text", {
      x: bx + 14, y: by + 40, "text-anchor": "start",
      fill: !h.active ? "#b91c1c" : (h.protected ? "#1d4ed8" : "#15803d"),
      "font-size": 10.5, "font-weight": "700",
    }, statusLine));
  });
}

function renderHostTable(hosts) {
  const tbody = document.getElementById("hostTableBody");
  tbody.innerHTML = "";
  hosts.forEach((h) => {
    const tr = document.createElement("tr");
    if (!h.active) tr.className = "row-inactive";

    const badge = h.active
      ? `<span class="badge badge-ok">ACTIVE</span>`
      : `<span class="badge badge-danger">INACTIVE (FLAGGED)</span>`;

    let actionBtn = `<span class="muted">Protected Gateway</span>`;
    if (!h.protected) {
      actionBtn = h.active
        ? `<div class="host-actions">
             <button class="btn btn-danger btn-sm" onclick="triggerHostAttack('${h.name}', 'tcp')">TCP Flood</button>
             <button class="btn btn-danger btn-sm" onclick="triggerHostAttack('${h.name}', 'udp')">UDP Flood</button>
             <button class="btn btn-danger btn-sm" onclick="triggerHostAttack('${h.name}', 'icmp')">ICMP Flood</button>
             <button class="btn btn-outline btn-sm" onclick="flagHost('${h.ip}')">Flag</button>
           </div>`
        : `<button class="btn btn-primary btn-sm" onclick="unblockHost('${h.ip}')">Restore Active</button>`;
    }

    tr.innerHTML = `
      <td>${badge}</td>
      <td><strong>${h.name}</strong></td>
      <td><code>${h.ip}</code></td>
      <td>${h.switch}:p${h.port}</td>
      <td>${h.role}</td>
      <td>${h.tx_mbps > 0 ? h.tx_mbps.toFixed(2) + " Mbps" : "0.00 Mbps"}</td>
      <td>${h.flag_reason || "-"}</td>
      <td>${actionBtn}</td>
    `;
    tbody.appendChild(tr);
  });
}

function renderEvents(events) {
  const box = document.getElementById("eventLog");
  box.innerHTML = "";
  events.forEach((ev) => {
    const div = document.createElement("div");
    div.className = `event-item ${ev.level || "info"}`;
    div.textContent = `[${ev.time} | +${ev.elapsed_sec}s] ${ev.message}`;
    box.appendChild(div);
  });
}

async function refreshState() {
  const myEpoch = actionEpoch;
  try {
    const res = await fetch("/api/state");
    const state = await res.json();
    if (myEpoch !== actionEpoch) return;

    document.getElementById("modeBadge").textContent = `MODE: ${state.mode.toUpperCase()}`;
    const congBadge = document.getElementById("congestionBadge");
    if (state.inactive_host_count > 0) {
      congBadge.className = "badge badge-danger";
      congBadge.textContent = `FLAGGED HOSTS: ${state.inactive_host_count}`;
    } else if (state.congested) {
      congBadge.className = "badge badge-warn";
      congBadge.textContent = "CONGESTION >= 80%";
    } else {
      congBadge.className = "badge badge-ok";
      congBadge.textContent = "STATUS: NORMAL";
    }

    document.getElementById("kpiStrategy").textContent = state.strategy;
    document.getElementById("kpiInterval").textContent = `${state.poll_interval_sec.toFixed(2)} s`;
    document.getElementById("kpiUtil").textContent = `${state.utilization_pct.toFixed(1)}%`;
    document.getElementById("kpiMsgs").textContent = `${state.total_messages} (${state.stats_requests}/${state.stats_replies})`;
    document.getElementById("kpiHosts").textContent = `${state.active_host_count} / ${state.inactive_host_count}`;
    document.getElementById("elapsedLabel").textContent = `Elapsed: ${state.elapsed_sec.toFixed(1)} s`;

    document.querySelectorAll(".btn-strategy").forEach((b) => {
      b.classList.toggle("active", b.dataset.strategy === state.strategy);
    });

    renderTopology(state);
    renderHostTable(state.hosts);
    renderEvents(state.events);
  } catch (err) {
    console.error("Failed refreshing state:", err);
  }
}

window.triggerHostAttack = (srcHost, method) => {
  const target = srcHost === "h_server" ? "h3" : "h_server";
  return apiPost("/api/attack", { method, src: srcHost, dst: target });
};
window.flagHost = (ip) => apiPost("/api/flag", { ip, reason: "Flagged by Operator (DROP)" });
window.unblockHost = (ip) => apiPost("/api/unblock", { ip });

document.querySelectorAll(".btn-strategy").forEach((btn) => {
  btn.addEventListener("click", () => apiPost("/api/strategy", { strategy: btn.dataset.strategy }));
});

document.getElementById("btnUnblockAll").addEventListener("click", () => apiPost("/api/unblock", { all: true }));
document.getElementById("btnReset").addEventListener("click", () => apiPost("/api/reset", {}));

refreshState();
setInterval(refreshState, 500);
