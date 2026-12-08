// netmon/web/static/dashboard.js
const $ = (id) => document.getElementById(id);
let selectedIface = null;

async function api(url, options) {
    const res = await fetch(url, options);
    if (!res.ok) throw new Error(`${url}: HTTP ${res.status}`);
    return res.json();
}

function updateClock() {
    const now = new Date();
    document.getElementById("current-date").textContent = now.toLocaleDateString("vi-VN");
    document.getElementById("current-time").textContent = now.toLocaleTimeString("vi-VN");
}
updateClock();
setInterval(updateClock, 1000);

// DB lưu giờ UTC dạng "YYYY-MM-DD HH:MM:SS"
const fmtTime = (s) =>
    s ? new Date(s.replace(" ", "T") + "Z").toLocaleString("vi-VN") : "--";

function fmtBytes(n) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) { n /= 1024; i++; }
    return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}

function button(label, url) {
    const b = document.createElement("button");
    b.className = "btn";
    b.textContent = label;
    b.onclick = async () => {
        b.disabled = true;
        try {
            await api(url, { method: "POST" });
            await refresh();
        } catch (e) {
            console.error(e);
            b.disabled = false;
        }
    };
    return b;
}

// Dùng textContent/append (không dùng innerHTML): hostname lấy từ mạng, có thể chứa mã độc
function fillTable(id, rows, emptyText) {
    const body = $(id);
    const columns = body.closest("table").querySelectorAll("th").length;
    const trs = rows.map((cells) => {
        const tr = document.createElement("tr");
        for (const cell of cells) {
            const td = document.createElement("td");
            td.append(cell ?? "--");
            tr.append(td);
        }
        return tr;
    });
    if (!trs.length) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = columns;
        td.className = "empty-table";
        td.textContent = emptyText;
        tr.append(td);
        trs.push(tr);
    }
    body.replaceChildren(...trs);
}

async function loadSummary() {
    const s = await api("/api/summary");
    $("total-devices").textContent = s.total_devices;
    $("online-devices").textContent = s.online;
    $("unknown-devices").textContent = s.unknown_devices;
    $("critical-events").textContent = s.unacked_events.critical;
}

async function loadDevices() {
    const devices = await api("/api/devices");
    fillTable("devices-table", devices.map((d) => [
        d.hostname,
        d.ip_address,
        d.mac_address,
        d.latency_ms != null && d.status === "up"
            ? `${d.status} (${d.latency_ms} ms)` : d.status,
        d.is_known ? "Approved" : button("Approve", `/api/devices/${d.id}/known`),
        fmtTime(d.last_seen),
    ]), "No device data available");
}

async function loadEvents() {
    const events = await api("/api/events?limit=20");
    fillTable("events-table", events.map((e) => {
        const type = document.createElement("span");
        type.textContent = e.type;
        type.title = e.message || "";
        const severity = document.createElement("span");
        severity.textContent = e.severity;
        severity.className = `sev-${e.severity}`;
        return [
            fmtTime(e.ts), type, e.src_ip, severity,
            e.acknowledged ? "Acknowledged" : button("Ack", `/api/events/${e.id}/ack`),
        ];
    }), "No event data available");
}

async function loadFlows() {
    const flows = await api("/api/flows?limit=20");
    const end = (ip, port) => (port == null ? ip : `${ip}:${port}`);
    fillTable("flows-table", flows.map((f) => [
        fmtTime(f.start_ts),
        end(f.src_ip, f.src_port),
        end(f.dst_ip, f.dst_port),
        f.protocol,
        f.packets,
        fmtBytes(f.bytes),
    ]), "No flow data available");
}

async function loadPorts() {
    const ports = await api("/api/ports");
    fillTable("ports-table", ports.map((p) => [
        p.hostname !== "unknown" ? p.hostname : p.ip_address,
        `${p.port_number}/${p.proto}`,
        p.service,
        p.state,
    ]), "No open ports found");
}

function interfaceSelect(names) {
    let select = $("iface-select");
    if (!select) {
        select = document.createElement("select");
        select.id = "iface-select";
        select.onchange = () => { selectedIface = select.value; refresh(); };
        $("network-interface").replaceChildren(select);
    }
    select.replaceChildren(...names.map((n) => new Option(n, n)));
    select.value = selectedIface;
}

function drawChart(rows) {
    const max = Math.max(1, ...rows.flatMap((r) => [r.send_rate, r.receive_rate]));
    const line = (key, color) => {
        const points = rows.map((r, i) =>
            `${(i / Math.max(1, rows.length - 1)) * 600},${145 - (r[key] / max) * 135}`
        ).join(" ");
        return `<polyline points="${points}" fill="none" stroke="var(${color})" stroke-width="2"/>`;
    };
    // Chỉ chèn số vào innerHTML
    $("traffic-chart").innerHTML =
        `<svg viewBox="0 0 600 150" width="100%" height="150" preserveAspectRatio="none">
            ${line("receive_rate", "--accent")}${line("send_rate", "--green")}
        </svg>`;
}

async function loadTraffic() {
    // API trả lẫn nhiều card mạng nên lọc ở phía client
    const all = await api("/api/traffic?limit=720");
    if (!all.length) return;
    const names = [...new Set(all.map((r) => r.iface))].sort();
    if (!names.includes(selectedIface)) {
        const total = {};
        for (const r of all) {
            total[r.iface] = (total[r.iface] || 0) + r.bytes_sent + r.bytes_received;
        }
        selectedIface = names.reduce((a, b) => (total[b] > total[a] ? b : a));
    }
    interfaceSelect(names);

    const rows = all.filter((r) => r.iface === selectedIface).slice(-60);
    const last = rows[rows.length - 1];
    const sum = (key) => rows.reduce((t, r) => t + r[key], 0);
    $("download-speed").textContent = `${fmtBytes(last.receive_rate)}/s`;
    $("upload-speed").textContent = `${fmtBytes(last.send_rate)}/s`;
    // Tổng của các mẫu đang hiển thị, không phải tổng từ lúc khởi động
    $("total-bytes-sent").textContent = fmtBytes(sum("bytes_sent"));
    $("total-bytes-received").textContent = fmtBytes(sum("bytes_received"));
    $("packets-sent").textContent = sum("packets_sent").toLocaleString("vi-VN");
    $("packets-received").textContent = sum("packets_received").toLocaleString("vi-VN");
    drawChart(rows);
}

let busy = false;
async function refresh() {
    if (busy) return;
    busy = true;
    const results = await Promise.allSettled([
        loadSummary(), loadDevices(), loadTraffic(),
        loadFlows(), loadEvents(), loadPorts(),
    ]);
    busy = false;

    const failed = results.filter((r) => r.status === "rejected");
    failed.forEach((r) => console.error(r.reason));
    $("service-status").textContent = failed.length ? "Some data failed to load" : "Connected";
    document.querySelector(".connection-indicator").style.background =
        failed.length ? "var(--red)" : "var(--green)";
    $("last-updated").textContent =
        `Last updated: ${new Date().toLocaleTimeString("vi-VN")}`;
}

refresh();
setInterval(refresh, 5000);