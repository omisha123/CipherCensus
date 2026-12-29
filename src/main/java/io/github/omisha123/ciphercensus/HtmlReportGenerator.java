package io.github.omisha123.ciphercensus;

import io.github.omisha123.ciphercensus.RiskClassifier.ClassifiedFinding;
import io.github.omisha123.ciphercensus.RiskClassifier.Status;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Generates a self-contained HTML report with summary cards, an inline SVG
 * risk breakdown chart, a filterable findings table, and a migration checklist.
 */
public class HtmlReportGenerator {

    public void write(Path outputPath, String targetPath, List<ClassifiedFinding> findings) throws IOException {
        String html = render(targetPath, findings);
        if (outputPath.getParent() != null) {
            Files.createDirectories(outputPath.getParent());
        }
        Files.writeString(outputPath, html, StandardCharsets.UTF_8);
    }

    public String render(String targetPath, List<ClassifiedFinding> findings) {
        Map<Status, Long> counts = new EnumMap<>(Status.class);
        for (Status s : Status.values()) {
            counts.put(s, 0L);
        }
        for (ClassifiedFinding cf : findings) {
            counts.merge(cf.status(), 1L, Long::sum);
        }

        StringBuilder sb = new StringBuilder(16_384);
        sb.append("""
                <!DOCTYPE html>
                <html lang="en">
                <head>
                <meta charset="UTF-8">
                <meta name="viewport" content="width=device-width, initial-scale=1.0">
                <title>CipherCensus Report</title>
                <style>
                  :root {
                    --bg: #0f172a; --card: #1e293b; --border: #334155;
                    --text: #f1f5f9; --muted: #94a3b8;
                    --broken: #ef4444; --weak: #f59e0b; --quantum: #a855f7;
                    --unknown: #64748b; --ok: #22c55e;
                  }
                  * { box-sizing: border-box; }
                  body { margin: 0; font-family: system-ui, -apple-system, sans-serif; background: var(--bg); color: var(--text); padding: 2rem; line-height: 1.5; }
                  .container { max-width: 1200px; margin: 0 auto; }
                  h1 { margin: 0 0 0.25rem; font-size: 1.8rem; }
                  .meta { color: var(--muted); font-size: 0.9rem; margin-bottom: 1.5rem; }
                  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(160px, 1fr)); gap: 1rem; margin-bottom: 1.5rem; }
                  .card { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1rem 1.25rem; }
                  .card .label { font-size: 0.8rem; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; }
                  .card .value { font-size: 2rem; font-weight: 700; margin-top: 0.25rem; }
                  .panel { background: var(--card); border: 1px solid var(--border); border-radius: 10px; padding: 1.25rem; margin-bottom: 1.5rem; }
                  .panel h2 { margin: 0 0 1rem; font-size: 1.15rem; }
                  .controls { display: flex; flex-wrap: wrap; gap: 0.5rem; margin-bottom: 1rem; align-items: center; }
                  .btn { background: #0f172a; color: var(--text); border: 1px solid var(--border); padding: 0.4rem 0.75rem; border-radius: 6px; cursor: pointer; font-size: 0.85rem; }
                  .btn.active { background: #3b82f6; border-color: #3b82f6; }
                  .search { margin-left: auto; background: #0f172a; color: var(--text); border: 1px solid var(--border); padding: 0.45rem 0.75rem; border-radius: 6px; min-width: 220px; }
                  table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
                  th, td { text-align: left; padding: 0.75rem 0.6rem; border-bottom: 1px solid var(--border); vertical-align: top; }
                  th { color: var(--muted); font-weight: 600; font-size: 0.8rem; text-transform: uppercase; }
                  .badge { display: inline-block; padding: 0.2rem 0.55rem; border-radius: 999px; font-size: 0.75rem; font-weight: 700; }
                  .badge-BROKEN { background: rgba(239,68,68,0.18); color: #fca5a5; }
                  .badge-WEAK { background: rgba(245,158,11,0.18); color: #fcd34d; }
                  .badge-QUANTUM_VULNERABLE { background: rgba(168,85,247,0.18); color: #d8b4fe; }
                  .badge-UNKNOWN { background: rgba(100,116,139,0.22); color: #cbd5e1; }
                  .badge-OK { background: rgba(34,197,94,0.18); color: #86efac; }
                  code { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 0.85em; background: #0f172a; padding: 0.15rem 0.35rem; border-radius: 4px; }
                  .checklist { list-style: none; padding: 0; margin: 0; }
                  .checklist li { padding: 0.6rem 0; border-bottom: 1px solid var(--border); display: flex; gap: 0.75rem; align-items: flex-start; }
                  .checklist li:last-child { border-bottom: none; }
                </style>
                </head>
                <body>
                <div class="container">
                """);

        sb.append("<h1>CipherCensus Report</h1>\n");
        sb.append("<div class=\"meta\">Target: <code>").append(escapeHtml(targetPath)).append("</code> &bull; Generated: ")
                .append(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").format(LocalDateTime.now()))
                .append("</div>\n");

        // Summary cards
        sb.append("<div class=\"cards\">\n");
        appendCard(sb, "Total Findings", findings.size(), "var(--text)");
        appendCard(sb, "Broken", counts.get(Status.BROKEN), "var(--broken)");
        appendCard(sb, "Weak", counts.get(Status.WEAK), "var(--weak)");
        appendCard(sb, "Quantum Vulnerable", counts.get(Status.QUANTUM_VULNERABLE), "var(--quantum)");
        appendCard(sb, "OK", counts.get(Status.OK), "var(--ok)");
        sb.append("</div>\n");

        // Inline SVG chart
        sb.append("<div class=\"panel\">\n<h2>Risk Breakdown</h2>\n");
        appendSvgChart(sb, counts, findings.size());
        sb.append("</div>\n");

        // Findings table
        sb.append("""
                <div class="panel">
                  <h2>Findings (Sorted by Priority)</h2>
                  <div class="controls">
                    <button class="btn active" onclick="filterStatus('ALL', this)">All</button>
                    <button class="btn" onclick="filterStatus('BROKEN', this)">Broken</button>
                    <button class="btn" onclick="filterStatus('WEAK', this)">Weak</button>
                    <button class="btn" onclick="filterStatus('QUANTUM_VULNERABLE', this)">Quantum</button>
                    <button class="btn" onclick="filterStatus('UNKNOWN', this)">Unknown</button>
                    <button class="btn" onclick="filterStatus('OK', this)">OK</button>
                    <input class="search" type="text" id="searchBox" placeholder="Search algorithm, file, API..." oninput="applyFilters()">
                  </div>
                  <table id="findingsTable">
                    <thead>
                      <tr>
                        <th>Score</th><th>Status</th><th>Algorithm</th><th>API</th><th>Origin</th><th>Location</th><th>Reason &amp; Replacement</th>
                      </tr>
                    </thead>
                    <tbody>
                """);

        for (ClassifiedFinding cf : findings) {
            Finding f = cf.finding();
            String where = f.line() >= 0 ? f.location() + ":" + f.line() : f.location();
            String algText = f.keySize() == null ? f.algorithm() : f.algorithm() + " (" + f.keySize() + "-bit)";
            sb.append("<tr data-status=\"").append(cf.status().name()).append("\">\n");
            sb.append("  <td><strong>").append(cf.priorityScore()).append("</strong></td>\n");
            sb.append("  <td><span class=\"badge badge-").append(cf.status().name()).append("\">")
                    .append(cf.status().name()).append("</span></td>\n");
            sb.append("  <td><code>").append(escapeHtml(algText)).append("</code></td>\n");
            sb.append("  <td>").append(escapeHtml(f.api())).append("</td>\n");
            sb.append("  <td>").append(f.origin().name()).append("</td>\n");
            sb.append("  <td><code>").append(escapeHtml(where)).append("</code></td>\n");
            sb.append("  <td>").append(escapeHtml(cf.reason()))
                    .append("<br><small style=\"color:var(--muted)\">Fix: ").append(escapeHtml(cf.replacement())).append("</small></td>\n");
            sb.append("</tr>\n");
        }

        sb.append("    </tbody>\n  </table>\n</div>\n");

        // Migration checklist
        Map<String, Status> checklist = new LinkedHashMap<>();
        for (ClassifiedFinding cf : findings) {
            if (cf.status() != Status.OK) {
                checklist.putIfAbsent(cf.replacement(), cf.status());
            }
        }
        sb.append("<div class=\"panel\">\n<h2>Migration Checklist</h2>\n");
        if (checklist.isEmpty()) {
            sb.append("<p style=\"color:var(--muted)\">No migrations required.</p>\n");
        } else {
            sb.append("<ul class=\"checklist\">\n");
            for (Map.Entry<String, Status> entry : checklist.entrySet()) {
                sb.append("  <li><input type=\"checkbox\"> <span><span class=\"badge badge-")
                        .append(entry.getValue().name()).append("\">").append(entry.getValue().name())
                        .append("</span> ").append(escapeHtml(entry.getKey())).append("</span></li>\n");
            }
            sb.append("</ul>\n");
        }
        sb.append("</div>\n");

        sb.append("""
                </div>
                <script>
                  let currentStatus = 'ALL';
                  function filterStatus(status, btn) {
                    currentStatus = status;
                    document.querySelectorAll('.btn').forEach(b => b.classList.remove('active'));
                    btn.classList.add('active');
                    applyFilters();
                  }
                  function applyFilters() {
                    const q = document.getElementById('searchBox').value.toLowerCase();
                    document.querySelectorAll('#findingsTable tbody tr').forEach(row => {
                      const matchesStatus = currentStatus === 'ALL' || row.dataset.status === currentStatus;
                      const matchesText = row.textContent.toLowerCase().includes(q);
                      row.style.display = (matchesStatus && matchesText) ? '' : 'none';
                    });
                  }
                </script>
                </body>
                </html>
                """);

        return sb.toString();
    }

    private static void appendCard(StringBuilder sb, String label, long value, String color) {
        sb.append("  <div class=\"card\"><div class=\"label\">").append(escapeHtml(label))
                .append("</div><div class=\"value\" style=\"color:").append(color).append("\">")
                .append(value).append("</div></div>\n");
    }

    private static void appendSvgChart(StringBuilder sb, Map<Status, Long> counts, int total) {
        int max = Math.max(1, total);
        Status[] order = {Status.BROKEN, Status.WEAK, Status.QUANTUM_VULNERABLE, Status.UNKNOWN, Status.OK};
        String[] colors = {"#ef4444", "#f59e0b", "#a855f7", "#64748b", "#22c55e"};
        int barHeight = 22;
        int gap = 10;
        int height = order.length * (barHeight + gap) + 10;

        sb.append("<svg viewBox=\"0 0 700 ").append(height).append("\" width=\"100%\" height=\"").append(height)
                .append("\" role=\"img\" aria-label=\"Risk breakdown chart\">\n");
        for (int i = 0; i < order.length; i++) {
            long count = counts.getOrDefault(order[i], 0L);
            int y = i * (barHeight + gap) + 5;
            double width = (count * 460.0) / max;
            sb.append("  <text x=\"0\" y=\"").append(y + 15).append("\" fill=\"#cbd5e1\" font-size=\"12\" font-family=\"system-ui, sans-serif\">")
                    .append(order[i].name()).append("</text>\n");
            sb.append("  <rect x=\"170\" y=\"").append(y).append("\" width=\"460\" height=\"").append(barHeight)
                    .append("\" rx=\"4\" fill=\"#0f172a\"/>\n");
            if (count > 0) {
                sb.append("  <rect x=\"170\" y=\"").append(y).append("\" width=\"").append(String.format("%.1f", width))
                        .append("\" height=\"").append(barHeight).append("\" rx=\"4\" fill=\"").append(colors[i]).append("\"/>\n");
            }
            sb.append("  <text x=\"645\" y=\"").append(y + 15).append("\" fill=\"#f1f5f9\" font-size=\"12\" font-weight=\"700\">")
                    .append(count).append("</text>\n");
        }
        sb.append("</svg>\n");
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;")
                .replace("<", "&lt;")
                .replace(">", "&gt;")
                .replace("\"", "&quot;")
                .replace("'", "&#39;");
    }
}
