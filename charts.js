function setupCanvas(canvas) {
  const rect = canvas.getBoundingClientRect();
  const dpr = window.devicePixelRatio || 1;
  const width = Math.max(300, Math.floor(rect.width));
  const height = Math.max(150, Math.floor(rect.height));
  canvas.width = width * dpr;
  canvas.height = height * dpr;
  const ctx = canvas.getContext('2d');
  ctx.scale(dpr, dpr);
  return { ctx, width, height };
}

export function renderTimelineChart(canvas, hourly) {
  if (!canvas) return;
  const { ctx, width, height } = setupCanvas(canvas);
  ctx.clearRect(0, 0, width, height);

  const pad = { top: 18, right: 16, bottom: 28, left: 34 };
  const plotW = width - pad.left - pad.right;
  const plotH = height - pad.top - pad.bottom;

  const maxVal = Math.max(
    6,
    ...hourly.map((h) => Math.max(h.threats, h.anomalies))
  );

  ctx.strokeStyle = '#1f2937';
  ctx.lineWidth = 1;
  ctx.font = '11px JetBrains Mono, monospace';
  ctx.fillStyle = '#64748b';

  const steps = 4;
  for (let i = 0; i <= steps; i++) {
    const y = pad.top + (plotH / steps) * i;
    const val = Math.round(maxVal - (maxVal / steps) * i);
    ctx.beginPath();
    ctx.moveTo(pad.left, y);
    ctx.lineTo(width - pad.right, y);
    ctx.stroke();
    ctx.fillText(String(val), 4, y + 4);
  }

  const drawSeries = (key, strokeColor, fillColor) => {
    const pts = hourly.map((item, idx) => {
      const x = pad.left + (idx / (hourly.length - 1)) * plotW;
      const y = pad.top + plotH - (item[key] / maxVal) * plotH;
      return { x, y };
    });

    ctx.beginPath();
    pts.forEach((p, idx) => {
      if (idx === 0) ctx.moveTo(p.x, p.y);
      else ctx.lineTo(p.x, p.y);
    });
    ctx.strokeStyle = strokeColor;
    ctx.lineWidth = 2.2;
    ctx.stroke();

    ctx.lineTo(pts[pts.length - 1].x, pad.top + plotH);
    ctx.lineTo(pts[0].x, pad.top + plotH);
    ctx.closePath();
    ctx.fillStyle = fillColor;
    ctx.fill();
  };

  drawSeries('threats', '#06b6d4', 'rgba(6, 182, 212, 0.14)');
  drawSeries('anomalies', '#f59e0b', 'rgba(245, 158, 11, 0.12)');

  ctx.fillStyle = '#64748b';
  [0, 6, 12, 18, 23].forEach((idx) => {
    const x = pad.left + (idx / 23) * plotW;
    const label = `${String(idx).padStart(2, '0')}:00`;
    ctx.fillText(label, Math.min(width - 38, Math.max(pad.left, x - 14)), height - 8);
  });
}

const VECTOR_COLORS = ['#06b6d4', '#f43f5e', '#f59e0b', '#3b82f6', '#10b981', '#a855f7'];

export function renderVectorChart(canvas, threats, legendEl) {
  if (!canvas) return;
  const { ctx, width, height } = setupCanvas(canvas);
  ctx.clearRect(0, 0, width, height);

  const counts = {};
  threats.forEach((t) => {
    counts[t.classification] = (counts[t.classification] || 0) + 1;
  });

  const entries = Object.entries(counts)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 5);

  const total = entries.reduce((sum, e) => sum + e[1], 0);
  const cx = width / 2;
  const cy = height / 2;
  const radius = Math.min(width, height) * 0.36;
  const innerRadius = radius * 0.62;

  if (total === 0) {
    ctx.beginPath();
    ctx.arc(cx, cy, radius, 0, Math.PI * 2);
    ctx.strokeStyle = '#1f2937';
    ctx.lineWidth = 14;
    ctx.stroke();
    if (legendEl) legendEl.innerHTML = '<div class="muted-text">No threat data recorded.</div>';
    return;
  }

  let startAngle = -Math.PI / 2;
  entries.forEach(([_, count], idx) => {
    const slice = (count / total) * Math.PI * 2;
    ctx.beginPath();
    ctx.moveTo(cx, cy);
    ctx.arc(cx, cy, radius, startAngle, startAngle + slice);
    ctx.closePath();
    ctx.fillStyle = VECTOR_COLORS[idx % VECTOR_COLORS.length];
    ctx.fill();
    startAngle += slice;
  });

  ctx.beginPath();
  ctx.arc(cx, cy, innerRadius, 0, Math.PI * 2);
  ctx.fillStyle = '#111827';
  ctx.fill();

  ctx.fillStyle = '#f1f5f9';
  ctx.font = '700 18px JetBrains Mono, monospace';
  ctx.textAlign = 'center';
  ctx.fillText(String(total), cx, cy + 4);
  ctx.fillStyle = '#64748b';
  ctx.font = '11px Inter, sans-serif';
  ctx.fillText('Events', cx, cy + 19);

  if (legendEl) {
    legendEl.innerHTML = entries
      .map(([name, count], idx) => {
        const color = VECTOR_COLORS[idx % VECTOR_COLORS.length];
        return `
          <div class="vector-row">
            <span class="vector-name">
              <i class="vector-dot" style="background:${color}"></i>
              <span>${escapeHtml(name)}</span>
            </span>
            <span class="vector-count">${count}</span>
          </div>
        `;
      })
      .join('');
  }
}

function escapeHtml(text) {
  return String(text)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;');
}
