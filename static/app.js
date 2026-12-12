(function () {
  "use strict";

  let activeModule = "02";
  let activeMode = "encrypt";
  const sessionLog = [];

  const moduleMeta = {
    "01": {
      title: "01 // Symmetric Ciphers (Caesar & XOR)",
      inputTitle: "Caesar & Block-XOR Parameters",
      inputSub: "Configure plaintext/ciphertext, shift, and hex key.",
      traceSub: "Byte-level XOR trace & 25-shift frequency analysis.",
      chartTitle: "Symmetric Cipher Visualization",
      chartSub: "Input ASCII vs. XOR ciphertext bytes (Encrypt) or 25-shift scores (Attack).",
      legend1: "Input Byte / Shift Score",
      legend2: "XOR Byte / Winning Shift",
    },
    "02": {
      title: "02 // Asymmetric & ECC (RSA & Elliptic Curves)",
      inputTitle: "RSA & Finite-Field ECC Parameters",
      inputSub: "Configure primes (p, q), curve (a, b, p), and scalar k=6.",
      traceSub: "RSA keygen/signatures & ECC scalar multiplication trace.",
      chartTitle: "ECC Finite-Field Scatter Plot",
      chartSub: "Curve points over F_p with generator G (amber) and Q = kG (emerald).",
      legend1: "Curve Points (F_p)",
      legend2: "Public Key Q = kG",
    },
    "03": {
      title: "03 // Brute-Force Lab (Search Space & Timing)",
      inputTitle: "Search-Space & Target Password",
      inputSub: "Select character sets and target password for timed cracking.",
      traceSub: "Combinations, crack-time estimates, and live itertools run.",
      chartTitle: "Brute-Force Exponential Curve (Log Scale)",
      chartSub: "Password length (1..10) vs. log10(|Σ|^L) & projected crack time.",
      legend1: "Complexity Curve",
      legend2: "Current Length",
    },
    "04": {
      title: "04 // OpenSSL Benchmark (RSA vs. ECC)",
      inputTitle: "Key Generation Benchmark",
      inputSub: "Compare ECC P-256 against RSA-2048 and RSA-4096.",
      traceSub: "Live keygen latency (ms), PEM sizes (bytes), & security bits.",
      chartTitle: "RSA vs. ECC Key Size & Speed Comparison",
      chartSub: "PEM private key size (bytes) and generation latency (ms).",
      legend1: "RSA-2048 / RSA-4096",
      legend2: "ECC P-256",
    },
  };

  async function apiPost(url, payload) {
    const res = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {}),
    });
    const data = await res.json();
    if (!res.ok) {
      throw new Error(data.error || `HTTP ${res.status}`);
    }
    return data;
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function clearTrace(badgeText) {
    const existingBanner = document.getElementById("cb-diagnostic-banner");
    if (existingBanner) existingBanner.remove();
    const tbody = document.getElementById("trace-rows");
    if (tbody) tbody.innerHTML = "";
    const badge = document.getElementById("trace-badge");
    if (badge && badgeText) badge.textContent = badgeText;
  }

  function addTraceRow(step, detail, metric, badgeText, badgeType) {
    const tbody = document.getElementById("trace-rows");
    if (!tbody) return;
    const badgeClass =
      badgeType === "success"
        ? "bg-success-container text-on-success-container"
        : badgeType === "error"
          ? "bg-error-container text-on-error-container"
          : badgeType === "warning"
            ? "bg-warning-container text-on-warning-container"
            : "bg-primary-container text-on-primary-container";

    const tr = document.createElement("tr");
    tr.className = "border-b border-outline-variant hover:bg-surface-container-low/50";
    tr.innerHTML = `
      <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-on-surface-variant">${escapeHtml(step)}</td>
      <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-on-surface">${escapeHtml(detail)}</td>
      <td class="px-gutter-md py-gutter-sm font-mono text-mono-sm text-on-surface-variant tabular-nums">${escapeHtml(metric)}</td>
      <td class="px-gutter-md py-gutter-sm text-right">
        <span class="inline-block font-mono text-label-sm px-gutter-xs py-0.5 rounded-xs ${badgeClass}">${escapeHtml(badgeText)}</span>
      </td>
    `;
    tbody.appendChild(tr);
  }

  function classifyError(msg) {
    const lower = msg.toLowerCase();
    if (lower.includes("not on the curve")) {
      return {
        code: "ERR_ECC_OFF_CURVE",
        explanation: msg,
        hint: "Use valid Lab 9 curve parameters: a = 2, b = 2, p = 17, G = (5, 1), k = 6.",
        preset: () => {
          document.getElementById("ecc-a").value = "2";
          document.getElementById("ecc-b").value = "2";
          document.getElementById("ecc-p").value = "17";
        },
      };
    }
    if (lower.includes("singular curve") || lower.includes("field modulus")) {
      return {
        code: "ERR_ECC_SINGULAR_CURVE",
        explanation: msg,
        hint: "Ensure p is prime >= 5 and 4a³ + 27b² ≠ 0 (mod p). Preset: a=2, b=2, p=17.",
        preset: () => {
          document.getElementById("ecc-a").value = "2";
          document.getElementById("ecc-b").value = "2";
          document.getElementById("ecc-p").value = "17";
        },
      };
    }
    if (lower.includes("not a prime") || lower.includes("distinct primes")) {
      return {
        code: "ERR_RSA_COMPOSITE_MODULUS",
        explanation: `${msg} Euler's totient φ(n) = (p-1)(q-1) requires distinct primes so gcd(e, φ(n)) = 1 holds.`,
        hint: "Use distinct prime numbers such as p = 61 and q = 53 (n = 3233).",
        preset: () => {
          document.getElementById("param-p").value = "61";
          document.getElementById("param-q").value = "53";
        },
      };
    }
    if (lower.includes("modulus n=")) {
      return {
        code: "ERR_RSA_MSG_EXCEEDS_MODULUS",
        explanation: msg,
        hint: "Choose larger primes (e.g., p=61, q=53 -> n=3233) so n > 127 for ASCII text.",
        preset: () => {
          document.getElementById("param-p").value = "61";
          document.getElementById("param-q").value = "53";
        },
      };
    }
    if (lower.includes("not in the selected")) {
      return {
        code: "ERR_CHARSET_MISMATCH",
        explanation: msg,
        hint: "Enable 'symbols' (includes space) or remove excluded characters from the target password.",
        preset: () => {
          document.getElementById("chk-az").checked = true;
          document.getElementById("chk-09").checked = true;
          document.getElementById("chk-sym").checked = true;
          updateCharsetCount();
        },
      };
    }
    return {
      code: "ERR_VALIDATION",
      explanation: msg,
      hint: "Reset to default lab parameters and re-run the operation.",
      preset: () => document.getElementById("reset-params-btn")?.click(),
    };
  }

  function renderError(err) {
    clearTrace("DIAGNOSTIC");
    const info = classifyError(err.message || String(err));
    const tableEl = document.getElementById("table-standard");
    if (!tableEl) return;

    const banner = document.createElement("div");
    banner.id = "cb-diagnostic-banner";
    banner.className =
      "cb-error-banner mb-gutter-md rounded-sm border border-[#DC2626] border-l-4 border-l-[#DC2626] bg-error-container/30 p-gutter-md flex flex-col gap-gutter-xs";
    banner.innerHTML = `
      <div class="flex items-center justify-between gap-gutter-sm">
        <span class="font-mono text-label-sm text-on-error-container bg-error-container px-gutter-xs py-0.5 rounded-xs">[${escapeHtml(info.code)}]</span>
        <button type="button" id="cb-quick-fix-btn" class="font-label text-label-sm bg-surface-container-lowest text-on-surface border border-outline-variant px-gutter-sm py-1 rounded-xs hover:bg-surface-container-low transition-colors">
          Apply Valid Preset
        </button>
      </div>
      <p class="font-mono text-mono-sm text-on-surface">${escapeHtml(info.explanation)}</p>
      <p class="font-body text-label-md text-on-surface-variant">Hint: ${escapeHtml(info.hint)}</p>
    `;
    tableEl.parentNode.insertBefore(banner, tableEl);

    document.getElementById("cb-quick-fix-btn")?.addEventListener("click", () => {
      info.preset();
      executeCurrentModule();
    });
  }

  function updateCharsetCount() {
    const az = document.getElementById("chk-az")?.checked;
    const num = document.getElementById("chk-09")?.checked;
    const sym = document.getElementById("chk-sym")?.checked;
    let count = 0;
    if (az) count += 26;
    if (num) count += 10;
    if (sym) count += 33;
    const lbl = document.getElementById("charset-size-label");
    if (lbl) lbl.textContent = `${count} chars`;
    return { az, num, sym, count };
  }

  function getSelectedCharsetName() {
    const { az, num, sym } = updateCharsetCount();
    if (az && num && sym) return "full_ascii";
    if (az && num) return "alphanumeric";
    if (az) return "lowercase";
    return "lowercase_digits";
  }

  // -------------------------------------------------------------------------
  // SVG Chart Renderers (viewBox 640 x 240, plot area x: 48..616, y: 20..202)
  // -------------------------------------------------------------------------
  function drawGrid(yMaxLabel, yMidLabel) {
    const x0 = 48, x1 = 560, y0 = 20, y1 = 202;
    const yMid = (y0 + y1) / 2;
    return `
      <line x1="${x0}" y1="${y0}" x2="${x1}" y2="${y0}" stroke="#1E293B" stroke-width="1"/>
      <line x1="${x0}" y1="${yMid}" x2="${x1}" y2="${yMid}" stroke="#1E293B" stroke-width="1"/>
      <line x1="${x0}" y1="${y1}" x2="${x1}" y2="${y1}" stroke="#334155" stroke-width="1.25"/>
      <line x1="${x0}" y1="${y0}" x2="${x0}" y2="${y1}" stroke="#334155" stroke-width="1.25"/>
      <text x="40" y="${y0 + 4}" text-anchor="end" fill="#94A3B8" font-size="10" font-family="JetBrains Mono">${escapeHtml(yMaxLabel)}</text>
      <text x="40" y="${yMid + 4}" text-anchor="end" fill="#94A3B8" font-size="10" font-family="JetBrains Mono">${escapeHtml(yMidLabel)}</text>
      <text x="40" y="${y1 + 4}" text-anchor="end" fill="#94A3B8" font-size="10" font-family="JetBrains Mono">0</text>
    `;
  }

  function renderEccScatterChart(data) {
    const layer = document.getElementById("svg-plot-layer");
    if (!layer) return;
    const p = data.p || 17;
    const x0 = 48, x1 = 560, y0 = 20, y1 = 202;
    const scaleX = (x) => x0 + (x / Math.max(1, p - 1)) * (x1 - x0);
    const scaleY = (y) => y1 - (y / Math.max(1, p - 1)) * (y1 - y0);

    let svg = drawGrid(String(p - 1), String(Math.floor((p - 1) / 2)));

    (data.curve_points || []).forEach(([x, y], idx) => {
      svg += `<circle class="cb-chart-item cb-point-anim cursor-pointer" style="animation-delay:${Math.min(idx * 8, 200)}ms" data-tooltip="Curve point (${x}, ${y}) mod ${p}" cx="${scaleX(x).toFixed(1)}" cy="${scaleY(y).toFixed(1)}" r="3.5" fill="#2563EB" opacity="0.85"/>`;
    });

    const pts = (data.steps || []).filter((s) => s.point).map((s) => s.point);
    for (let i = 0; i < pts.length - 1; i++) {
      const [px1, py1] = pts[i];
      const [px2, py2] = pts[i + 1];
      svg += `<line x1="${scaleX(px1).toFixed(1)}" y1="${scaleY(py1).toFixed(1)}" x2="${scaleX(px2).toFixed(1)}" y2="${scaleY(py2).toFixed(1)}" stroke="#94A3B8" stroke-width="1.2" stroke-dasharray="4,3" opacity="0.75"/>`;
    }

    if (data.G) {
      const [gx, gy] = data.G;
      svg += `<circle class="cb-chart-item cb-point-anim cursor-pointer" data-tooltip="Generator G = (${gx}, ${gy})" cx="${scaleX(gx).toFixed(1)}" cy="${scaleY(gy).toFixed(1)}" r="6" fill="#D97706" stroke="#FFFFFF" stroke-width="1.5"/>`;
      svg += `<text x="${scaleX(gx) + 9}" y="${scaleY(gy) - 6}" fill="#FCD34D" font-size="11" font-family="JetBrains Mono">G(${gx},${gy})</text>`;
    }

    if (data.Q) {
      const [qx, qy] = data.Q;
      svg += `<circle class="cb-chart-item cb-point-anim cursor-pointer" data-tooltip="Public Key Q = ${data.k}G = (${qx}, ${qy})" cx="${scaleX(qx).toFixed(1)}" cy="${scaleY(qy).toFixed(1)}" r="6" fill="#059669" stroke="#FFFFFF" stroke-width="1.5"/>`;
      svg += `<text x="${scaleX(qx) + 9}" y="${scaleY(qy) + 14}" fill="#6EE7B7" font-size="11" font-family="JetBrains Mono">Q(${qx},${qy})</text>`;
    }

    svg += `<text x="${x0}" y="220" text-anchor="middle" fill="#94A3B8" font-size="10" font-family="JetBrains Mono">0</text>`;
    svg += `<text x="${x1}" y="220" text-anchor="middle" fill="#94A3B8" font-size="10" font-family="JetBrains Mono">${p - 1}</text>`;
    layer.innerHTML = svg;
    bindChartTooltips();
  }

  function renderSymmetricXorChart(trace) {
    const layer = document.getElementById("svg-plot-layer");
    if (!layer || !trace || !trace.length) return;
    const x0 = 48, x1 = 560, y0 = 20, y1 = 202;
    const slice = trace.slice(0, 14);
    const groupW = (x1 - x0) / slice.length;
    const barW = Math.max(8, groupW * 0.34);

    let svg = drawGrid("255", "128");
    slice.forEach((row, idx) => {
      const xBase = x0 + idx * groupW + groupW * 0.14;
      const inH = (row.ascii / 255) * (y1 - y0);
      const xorVal = parseInt(row.xor_hex, 16) || 0;
      const outH = (xorVal / 255) * (y1 - y0);

      svg += `<rect class="cb-chart-item cb-bar-anim cursor-pointer" style="animation-delay:${idx * 25}ms" data-tooltip="Input '${escapeHtml(row.char)}' = ${row.ascii} (0x${row.ascii.toString(16)})" x="${xBase.toFixed(1)}" y="${(y1 - inH).toFixed(1)}" width="${barW.toFixed(1)}" height="${inH.toFixed(1)}" fill="#2563EB" rx="2"/>`;
      svg += `<rect class="cb-chart-item cb-bar-anim cursor-pointer" style="animation-delay:${idx * 25 + 40}ms" data-tooltip="XOR Out = 0x${row.xor_hex} (${xorVal})" x="${(xBase + barW + 2).toFixed(1)}" y="${(y1 - outH).toFixed(1)}" width="${barW.toFixed(1)}" height="${outH.toFixed(1)}" fill="#059669" rx="2"/>`;
      svg += `<text x="${(xBase + barW).toFixed(1)}" y="220" text-anchor="middle" fill="#94A3B8" font-size="10" font-family="JetBrains Mono">${escapeHtml(row.char)}</text>`;
    });
    layer.innerHTML = svg;
    bindChartTooltips();
  }

  function renderCaesarCrackChart(candidates, bestShift) {
    const layer = document.getElementById("svg-plot-layer");
    if (!layer || !candidates || !candidates.length) return;
    const x0 = 48, x1 = 560, y0 = 20, y1 = 202;
    const maxScore = Math.max(...candidates.map((c) => c.score), 1);
    const barW = (x1 - x0) / candidates.length - 3;

    let svg = drawGrid(maxScore.toFixed(0), (maxScore / 2).toFixed(0));
    candidates.forEach((c, idx) => {
      const barH = (c.score / maxScore) * (y1 - y0);
      const x = x0 + idx * (barW + 3);
      const y = y1 - barH;
      const fill = c.shift === bestShift ? "#059669" : "#2563EB";
      svg += `<rect class="cb-chart-item cb-bar-anim cursor-pointer" style="animation-delay:${idx * 15}ms" data-tooltip="Shift ${c.shift}: score ${c.score} | ${escapeHtml(c.plaintext.slice(0, 20))}" x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${barH.toFixed(1)}" fill="${fill}" rx="2"/>`;
      if (c.shift % 5 === 0 || c.shift === bestShift) {
        svg += `<text x="${(x + barW / 2).toFixed(1)}" y="220" text-anchor="middle" fill="#94A3B8" font-size="9" font-family="JetBrains Mono">${c.shift}</text>`;
      }
    });
    layer.innerHTML = svg;
    bindChartTooltips();
  }

  function renderBruteforceChart(curve, currentLen) {
    const layer = document.getElementById("svg-plot-layer");
    if (!layer || !curve || !curve.length) return;
    const x0 = 48, x1 = 560, y0 = 20, y1 = 202;
    const maxLog = Math.max(...curve.map((c) => Math.log10(Math.max(1, c.combinations))));
    const minLog = Math.min(...curve.map((c) => Math.log10(Math.max(1, c.combinations))));
    const span = Math.max(1, maxLog - minLog);

    let svg = drawGrid(`10^${maxLog.toFixed(0)}`, `10^${((maxLog + minLog) / 2).toFixed(0)}`);
    const points = curve.map((c, idx) => {
      const x = x0 + (idx / (curve.length - 1)) * (x1 - x0);
      const y = y1 - ((Math.log10(Math.max(1, c.combinations)) - minLog) / span) * (y1 - y0);
      return { x, y, c };
    });

    const poly = points.map((pt) => `${pt.x.toFixed(1)},${pt.y.toFixed(1)}`).join(" ");
    svg += `<polyline fill="none" stroke="#2563EB" stroke-width="2.5" points="${poly}"/>`;
    points.forEach((pt, idx) => {
      const isCurrent = pt.c.length === currentLen;
      svg += `<circle class="cb-chart-item cb-point-anim cursor-pointer" style="animation-delay:${idx * 30}ms" data-tooltip="Len ${pt.c.length}: ${pt.c.combinations.toLocaleString()} combos (${pt.c.time_1e9_fmt} @ 10^9/s)" cx="${pt.x.toFixed(1)}" cy="${pt.y.toFixed(1)}" r="${isCurrent ? 6 : 4}" fill="${isCurrent ? "#059669" : "#93C5FD"}" stroke="${isCurrent ? "#FFFFFF" : "none"}" stroke-width="1.5"/>`;
      svg += `<text x="${pt.x.toFixed(1)}" y="220" text-anchor="middle" fill="${isCurrent ? "#6EE7B7" : "#94A3B8"}" font-size="10" font-family="JetBrains Mono">${pt.c.length}</text>`;
    });
    layer.innerHTML = svg;
    bindChartTooltips();
  }

  function renderBenchmarkChart(rows) {
    const layer = document.getElementById("svg-plot-layer");
    if (!layer || !rows || !rows.length) return;
    const x0 = 48, x1 = 560, y0 = 20, y1 = 202;
    const maxBytes = Math.max(...rows.map((r) => r.private_key_bytes), 1);
    const barW = 90;
    const gap = (x1 - x0 - rows.length * barW) / (rows.length + 1);

    let svg = drawGrid(`${maxBytes}B`, `${Math.round(maxBytes / 2)}B`);
    rows.forEach((r, idx) => {
      const x = x0 + gap + idx * (barW + gap);
      const barH = (r.private_key_bytes / maxBytes) * (y1 - y0 - 12);
      const y = y1 - barH;
      const color = r.algorithm.startsWith("ECC") ? "#059669" : "#2563EB";
      svg += `<rect class="cb-chart-item cb-bar-anim cursor-pointer" style="animation-delay:${idx * 60}ms" data-tooltip="${r.label}: ${r.private_key_bytes} B priv / ${r.public_key_bytes} B pub (${r.latency_ms} ms)" x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW}" height="${barH.toFixed(1)}" fill="${color}" rx="3"/>`;
      svg += `<text x="${(x + barW / 2).toFixed(1)}" y="${(y - 6).toFixed(1)}" text-anchor="middle" fill="#F1F5F9" font-size="11" font-family="JetBrains Mono">${r.private_key_bytes} B</text>`;
      svg += `<text x="${(x + barW / 2).toFixed(1)}" y="220" text-anchor="middle" fill="#94A3B8" font-size="10" font-family="JetBrains Mono">${r.algorithm}</text>`;
    });
    layer.innerHTML = svg;
    bindChartTooltips();
  }

  function bindChartTooltips() {
    const tooltip = document.getElementById("svg-chart-tooltip");
    if (!tooltip) return;
    document.querySelectorAll(".cb-chart-item").forEach((el) => {
      el.addEventListener("mouseenter", (e) => {
        const text = el.getAttribute("data-tooltip");
        if (!text) return;
        tooltip.textContent = text;
        tooltip.classList.remove("hidden");
        tooltip.style.left = `${e.clientX + 12}px`;
        tooltip.style.top = `${e.clientY - 28}px`;
      });
      el.addEventListener("mousemove", (e) => {
        tooltip.style.left = `${e.clientX + 12}px`;
        tooltip.style.top = `${e.clientY - 28}px`;
      });
      el.addEventListener("mouseleave", () => {
        tooltip.classList.add("hidden");
      });
    });
  }

  function renderBenchmarkMatrix(bench) {
    const tbody = document.getElementById("benchmark-matrix-rows");
    const badge = document.getElementById("benchmark-backend-badge");
    if (badge && bench.backend) {
      badge.textContent = `Backend: ${bench.backend}`;
    }
    if (!tbody || !bench.rows) return;
    tbody.innerHTML = "";
    bench.rows.forEach((r) => {
      const isEcc = r.algorithm.startsWith("ECC");
      const secBadge = isEcc
        ? `<span class="inline-flex items-center gap-gutter-xs font-label text-label-sm bg-success-container text-on-success-container px-gutter-sm py-gutter-xs rounded-full"><span class="w-1.5 h-1.5 rounded-full bg-success"></span>${r.security_bits}-bit · Recommended</span>`
        : r.security_bits <= 112
          ? `<span class="inline-flex items-center gap-gutter-xs font-label text-label-sm bg-warning-container text-on-warning-container px-gutter-sm py-gutter-xs rounded-full"><span class="w-1.5 h-1.5 rounded-full bg-warning"></span>${r.security_bits}-bit · Legacy</span>`
          : `<span class="inline-flex items-center gap-gutter-xs font-label text-label-sm bg-primary-container text-on-primary-container px-gutter-sm py-gutter-xs rounded-full"><span class="w-1.5 h-1.5 rounded-full bg-primary"></span>${r.security_bits}-bit · Strong</span>`;

      const tr = document.createElement("tr");
      tr.className = "hover:bg-surface transition-colors duration-state-change";
      tr.innerHTML = `
        <td class="px-gutter-lg py-gutter-md"><div class="flex flex-col"><span class="font-title text-title-sm text-on-surface">${escapeHtml(r.label)}</span><span class="font-mono text-mono-sm text-on-surface-variant">${r.key_bits}-bit · ${escapeHtml(r.backend)}</span></div></td>
        <td class="px-gutter-lg py-gutter-md"><span class="font-mono text-mono-md text-on-surface tabular-nums">${r.private_key_bytes} B / ${r.public_key_bytes} B</span></td>
        <td class="px-gutter-lg py-gutter-md"><span class="font-mono text-mono-md text-on-surface tabular-nums">${r.latency_ms} ms</span></td>
        <td class="px-gutter-lg py-gutter-md"><span class="font-mono text-mono-md text-on-surface tabular-nums">${r.latency_ms > 0 ? Math.round(1000 / r.latency_ms).toLocaleString() : "—"} keygen/s</span></td>
        <td class="px-gutter-lg py-gutter-md">${secBadge}</td>
      `;
      tbody.appendChild(tr);
    });
  }

  // -------------------------------------------------------------------------
  // Module Execution
  // -------------------------------------------------------------------------
  async function executeCurrentModule() {
    const t0 = performance.now();
    const inputVal = document.getElementById("plaintext-input")?.value ?? "CRYPTO_2026";

    try {
      if (activeModule === "01") {
        if (activeMode === "encrypt") {
          const caesar = await apiPost("/api/symmetric/caesar", { action: "encrypt", text: inputVal, shift: 3 });
          const xor = await apiPost("/api/symmetric/xor", { action: "process", input: inputVal, key_hex: "4b6579" });
          clearTrace("ENCRYPT / XOR");
          addTraceRow("CAESAR (+3)", caesar.result, `shift=${caesar.shift}`, "OK", "success");
          xor.trace.forEach((row) => {
            addTraceRow(`BYTE[${row.index}] '${row.char}'`, `${row.msg_bin} ^ ${row.key_bin} = ${row.xor_bin}`, `0x${row.xor_hex}`, `BLK ${row.block}`, "info");
          });
          renderSymmetricXorChart(xor.trace);
          sessionLog.push({ module: "01-Symmetric", mode: "encrypt", input: inputVal, caesar, xor_hex: xor.output_hex });
        } else {
          const caesar = await apiPost("/api/symmetric/caesar", { action: "encrypt", text: inputVal, shift: 7 });
          const cracked = await apiPost("/api/symmetric/caesar", { action: "crack", text: caesar.result });
          const ttp = await apiPost("/api/symmetric/xor", {
            action: "crib_drag",
            cipher1_hex: "48656c6c6f",
            cipher2_hex: "576f726c64",
            crib: "Hello",
          });
          clearTrace("ATTACK / CRACK");
          addTraceRow(`BEST SHIFT ${cracked.best_shift}`, cracked.best_plaintext, `score=${cracked.best_score}`, "CRACKED", "success");
          cracked.candidates.slice(0, 5).forEach((c) => {
            addTraceRow(`SHIFT ${c.shift}`, c.plaintext, `score=${c.score}`, c.shift === cracked.best_shift ? "BEST" : "CAND", "info");
          });
          addTraceRow("TWO-TIME PAD", `C1^C2 = 0x${ttp.xored_hex}`, `matches=${ttp.crib_matches.length}`, "LEAKED", "warning");
          renderCaesarCrackChart(cracked.candidates, cracked.best_shift);
          sessionLog.push({ module: "01-Symmetric", mode: "attack", cracked, ttp });
        }
      } else if (activeModule === "02") {
        const p = Number(document.getElementById("param-p")?.value || 61);
        const q = Number(document.getElementById("param-q")?.value || 53);
        const eccA = Number(document.getElementById("ecc-a")?.value || 2);
        const eccB = Number(document.getElementById("ecc-b")?.value || 2);
        const eccP = Number(document.getElementById("ecc-p")?.value || 17);

        if (activeMode === "encrypt") {
          const rsaKeys = await apiPost("/api/rsa/keygen", { p, q });
          const rsaEnc = await apiPost("/api/rsa/process", { action: "encrypt", mode: "text", message: inputVal, e: rsaKeys.e, n: rsaKeys.n });
          const rsaSig = await apiPost("/api/rsa/process", { action: "sign", message: inputVal, d: rsaKeys.d, n: rsaKeys.n });
          const rsaVer = await apiPost("/api/rsa/process", { action: "verify", message: inputVal, signature: rsaSig.signature, e: rsaKeys.e, n: rsaKeys.n });
          const eccTrace = await apiPost("/api/ecc/trace", { a: eccA, b: eccB, p: eccP, gx: 5, gy: 1, k: 6 });

          clearTrace("RSA + ECC");
          addTraceRow("RSA KEYGEN", `n=${rsaKeys.n}, phi=${rsaKeys.phi}, e=${rsaKeys.e}, d=${rsaKeys.d}`, `${rsaKeys.bit_length}-bit`, "OK", "success");
          addTraceRow("RSA CIPHER", `[${rsaEnc.ciphertext_blocks.slice(0, 6).join(", ")}${rsaEnc.ciphertext_blocks.length > 6 ? "..." : ""}]`, `${rsaEnc.ciphertext_blocks.length} blocks`, "ENCRYPTED", "info");
          addTraceRow("SHA-256 SIG", `sig=${rsaSig.signature} | ${rsaVer.status}`, `h=${rsaSig.digest_int_mod_n}`, rsaVer.verified ? "VERIFIED OK" : "FAILED", rsaVer.verified ? "success" : "error");
          eccTrace.steps.forEach((st) => {
            addTraceRow(st.label, st.point ? `(${st.point[0]}, ${st.point[1]})` : "O (Infinity)", st.slope !== null ? `s=${st.slope}` : st.operation, st.operation, st.step === eccTrace.k ? "success" : "info");
          });
          renderEccScatterChart(eccTrace);
          sessionLog.push({ module: "02-Asymmetric", mode: "encrypt", rsaKeys, eccTrace });
        } else {
          const rsaKeys = await apiPost("/api/rsa/keygen", { p, q });
          const factored = await apiPost("/api/rsa/factor", { n: rsaKeys.n, e: rsaKeys.e });
          const eccTrace = await apiPost("/api/ecc/trace", { a: eccA, b: eccB, p: eccP, gx: 5, gy: 1, k: 6 });
          const ecdlp = await apiPost("/api/ecc/ecdlp", { a: eccA, b: eccB, p: eccP, gx: 5, gy: 1, qx: eccTrace.Q[0], qy: eccTrace.Q[1] });
          clearTrace("FACTOR + ECDLP");
          addTraceRow("RSA FACTOR", `n=${factored.n} -> p=${factored.p}, q=${factored.q}, d=${factored.recovered_d}`, `${factored.elapsed_ms} ms`, "BROKEN", "error");
          addTraceRow("TOY ECDLP", `Recovered k=${ecdlp.k} from Q=(${ecdlp.Q[0]}, ${ecdlp.Q[1]})`, `${ecdlp.steps_taken} steps`, "SOLVED", "warning");
          renderEccScatterChart(eccTrace);
          sessionLog.push({ module: "02-Asymmetric", mode: "attack", factored, ecdlp });
        }
      } else if (activeModule === "03") {
        const charset = getSelectedCharsetName();
        if (activeMode === "encrypt") {
          const est = await apiPost("/api/bruteforce/estimate", { charset, length: Math.max(1, inputVal.length) });
          clearTrace("SEARCH SPACE");
          addTraceRow(`CHARSET (${est.charset_name})`, `Size=${est.charset_size}, Length=${est.length}`, `${est.exact_combinations.toLocaleString()} combos`, "EXACT", "info");
          Object.entries(est.estimates).forEach(([rate, info]) => {
            addTraceRow(`RATE ${rate} g/s`, "Estimated crack time", info.formatted, "ESTIMATE", "warning");
          });
          renderBruteforceChart(est.growth_curve, est.length);
          sessionLog.push({ module: "03-BruteForce", mode: "estimate", est });
        } else {
          const run = await apiPost("/api/bruteforce/run", { target: inputVal, charset });
          clearTrace(run.cracked ? "CRACKED" : "INFEASIBLE");
          addTraceRow("LIVE BRUTE-FORCE", run.status, `${run.attempts.toLocaleString()} attempts / ${run.elapsed_ms} ms`, run.cracked ? "CRACKED" : "CAPPED", run.cracked ? "error" : "success");
          renderBruteforceChart(run.space_info.growth_curve, run.target_length);
          sessionLog.push({ module: "03-BruteForce", mode: "attack", run });
        }
      } else if (activeModule === "04") {
        const bench = await apiPost("/api/benchmark/run", {});
        clearTrace(bench.backend.toUpperCase());
        bench.rows.forEach((r) => {
          addTraceRow(r.label, `Priv: ${r.private_key_bytes} B | Pub: ${r.public_key_bytes} B`, `${r.latency_ms} ms`, `${r.security_bits}-bit sec`, r.algorithm.startsWith("ECC") ? "success" : "info");
        });
        renderBenchmarkChart(bench.rows);
        renderBenchmarkMatrix(bench);
        sessionLog.push({ module: "04-Benchmark", bench });
      }

      const dt = Math.max(0.1, performance.now() - t0).toFixed(2);
      const timingEl = document.getElementById("exec-timing-label");
      if (timingEl) timingEl.textContent = `Last run: ${dt} ms`;
    } catch (err) {
      renderError(err);
    }
  }

  function updateContextPanels() {
    const rsaGroup = document.getElementById("rsa-params-group");
    const eccGroup = document.getElementById("ecc-params-group");
    const chkAz = document.getElementById("chk-az");
    const charsetGroup = chkAz ? chkAz.closest(".pt-gutter-sm") : null;

    if (rsaGroup) rsaGroup.hidden = activeModule !== "02";
    if (eccGroup) eccGroup.hidden = activeModule !== "02";
    if (charsetGroup) charsetGroup.hidden = activeModule !== "03";
  }

  function updateModuleUI() {
    const meta = moduleMeta[activeModule];
    document.getElementById("active-breadcrumb").textContent = meta.title;
    document.getElementById("input-card-title").textContent = meta.inputTitle;
    document.getElementById("input-card-subtitle").textContent = meta.inputSub;
    document.getElementById("trace-subtitle").textContent = meta.traceSub;
    document.getElementById("chart-title").textContent = meta.chartTitle;
    document.getElementById("chart-subtitle").textContent = meta.chartSub;

    const l1 = document.getElementById("chart-legend-1");
    const l2 = document.getElementById("chart-legend-2");
    if (l1) l1.textContent = meta.legend1;
    if (l2) l2.textContent = meta.legend2;

    const pill = document.getElementById("mode-status-pill");
    if (pill) {
      pill.textContent = activeMode === "encrypt" ? "BUILD / ENCRYPT" : "CRYPTANALYSIS / ATTACK";
    }
    updateContextPanels();
  }

  function exportReport() {
    const lines = [
      "# CryptoBench v1.0 — Lab Report",
      `Generated: ${new Date().toISOString()}`,
      `Total Operations Logged: ${sessionLog.length}`,
      "",
      "```json",
      JSON.stringify(sessionLog, null, 2),
      "```",
    ];
    const blob = new Blob([lines.join("\n")], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `cryptobench-report-${Date.now()}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  document.querySelectorAll(".nav-module-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeModule = btn.getAttribute("data-module");
      document.querySelectorAll(".nav-module-btn").forEach((b) => {
        const isCurrent = b.getAttribute("data-module") === activeModule;
        b.setAttribute("aria-current", isCurrent ? "page" : "false");
        b.className = isCurrent
          ? "nav-module-btn w-full text-left px-gutter-sm py-gutter-sm rounded-sm flex items-start gap-gutter-sm bg-primary-container text-on-primary-container border border-outline-variant transition-colors duration-state-change ease-state-change"
          : "nav-module-btn w-full text-left px-gutter-sm py-gutter-sm rounded-sm flex items-start gap-gutter-sm text-on-surface-variant hover:bg-surface-container-low hover:text-on-surface transition-colors duration-state-change ease-state-change";
      });
      updateModuleUI();
      executeCurrentModule();
    });
  });

  document.querySelectorAll(".mode-toggle-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      activeMode = btn.getAttribute("data-mode");
      document.querySelectorAll(".mode-toggle-btn").forEach((b) => {
        const isAct = b.getAttribute("data-mode") === activeMode;
        b.setAttribute("aria-pressed", isAct ? "true" : "false");
        b.className = isAct
          ? "mode-toggle-btn px-gutter-md py-1 rounded-xs font-label text-label-md bg-surface-container-lowest text-on-surface border border-outline-variant transition-colors duration-state-change ease-state-change"
          : "mode-toggle-btn px-gutter-md py-1 rounded-xs font-label text-label-md text-on-surface-variant border border-transparent hover:text-on-surface transition-colors duration-state-change ease-state-change";
      });
      updateModuleUI();
      executeCurrentModule();
    });
  });

  document.getElementById("execute-op-btn")?.addEventListener("click", executeCurrentModule);

  document.getElementById("reset-params-btn")?.addEventListener("click", () => {
    document.getElementById("plaintext-input").value = "CRYPTO_2026";
    document.getElementById("param-p").value = "61";
    document.getElementById("param-q").value = "53";
    document.getElementById("param-e").value = "17";
    document.getElementById("ecc-a").value = "2";
    document.getElementById("ecc-b").value = "2";
    document.getElementById("ecc-p").value = "17";
    document.getElementById("chk-az").checked = true;
    document.getElementById("chk-09").checked = true;
    document.getElementById("chk-sym").checked = false;
    updateCharsetCount();
    executeCurrentModule();
  });

  document.getElementById("export-report-btn")?.addEventListener("click", exportReport);

  document.getElementById("copy-trace-btn")?.addEventListener("click", () => {
    const text = document.getElementById("trace-rows")?.innerText || "";
    if (navigator.clipboard && text) {
      navigator.clipboard.writeText(text);
    }
  });

  ["chk-az", "chk-09", "chk-sym"].forEach((id) => {
    document.getElementById(id)?.addEventListener("change", updateCharsetCount);
  });

  updateCharsetCount();
  updateModuleUI();
  executeCurrentModule();
})();
