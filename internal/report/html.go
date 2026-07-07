package report

import (
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"log"
	"os"
	"time"
)

type DashboardData struct {
	TotalEvents      int
	CriticalAlerts   int
	GeneratedAt      string
	Events           []EventRow
	RiskDonutJSON    template.JS
	TimelineLabels   template.JS
	TimelineRiskData template.JS
}

type EventRow struct {
	ID         int
	EventType  string
	FilePath   string
	EventTime  string
	RiskScore  int
	RiskBadge  string
	BadgeColor string
	SHA256     string
	FileSize   string
}

func formatBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(b)/float64(div), "KMGTPE"[exp])
}

const dashboardHTML = `
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Integrity Watch Dashboard</title>
    <script src="https://cdn.tailwindcss.com"></script>

    <script src="https://cdn.jsdelivr.net/npm/chart.js"></script>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Fira+Code:wght@400;600&family=Outfit:wght@300;400;600;800&display=swap');
        
        body { 
            background-color: #09090b; 
            background-image: radial-gradient(circle at 50% -20%, #3b0764 0%, #09090b 60%);
            background-attachment: fixed;
            color: #fafafa; 
            font-family: 'Outfit', sans-serif; 
        }
        
        .font-mono { font-family: 'Fira Code', monospace; }
        
        .glass-panel {
            background: rgba(24, 24, 27, 0.4);
            backdrop-filter: blur(12px);
            -webkit-backdrop-filter: blur(12px);
            border: 1px solid rgba(217, 70, 239, 0.15);
            box-shadow: 0 4px 30px rgba(0, 0, 0, 0.5);
        }
        
        .glass-panel:hover {
            border: 1px solid rgba(217, 70, 239, 0.3);
            box-shadow: 0 0 20px rgba(217, 70, 239, 0.1);
        }
        
        .hash-cell { max-width: 120px; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; position: relative; margin: 0 auto; }
        .hash-cell:hover { 
            white-space: normal; word-break: break-all; background: #18181b; 
            position: absolute; left: 50%; transform: translateX(-50%); z-index: 50; 
            padding: 12px; border: 1px solid #d946ef; border-radius: 6px; 
            box-shadow: 0 0 20px rgba(217, 70, 239, 0.4); max-width: 350px; text-align: center; 
        }
        
        ::-webkit-scrollbar { width: 6px; height: 6px; }
        ::-webkit-scrollbar-track { background: transparent; }
        ::-webkit-scrollbar-thumb { background: #3f3f46; border-radius: 10px; }
        ::-webkit-scrollbar-thumb:hover { background: #d946ef; }

        @media print {
            @page { size: landscape; margin: 10mm; }
            body { 
                background: #09090b !important; 
                -webkit-print-color-adjust: exact !important; 
                print-color-adjust: exact !important; 
            }
            .no-print { display: none !important; }
            .glass-panel { break-inside: avoid; border: 1px solid #3f3f46 !important; }
            td, th { break-inside: avoid; }
        }
    </style>
</head>
<body class="p-4 md:p-8 min-h-screen selection:bg-fuchsia-500 selection:text-white">
    <div class="flex flex-col items-center border-b border-fuchsia-900/30 pb-8 mb-8 relative">
            <button onclick="window.print()" class="no-print absolute right-0 top-0 bg-fuchsia-600 hover:bg-fuchsia-500 text-white font-bold py-2 px-4 rounded-lg flex items-center gap-2 transition-all shadow-[0_0_15px_rgba(217,70,239,0.4)]">
                Export PDF
            </button>
            <h1 class="text-5xl md:text-6xl font-extrabold tracking-tighter text-transparent bg-clip-text bg-gradient-to-r from-fuchsia-400 via-purple-500 to-indigo-500 mb-3 drop-shadow-lg text-center mt-8 md:mt-0">
                INTEGRITY WATCH
            </h1>
            <p class="text-purple-300/70 uppercase tracking-[0.25em] text-xs font-semibold mb-6 text-center">
                Enterprise File Integrity & Forensic Analysis
            </p>
            <div class="inline-flex items-center gap-3 bg-black/40 border border-fuchsia-900/50 rounded-full px-5 py-2 text-xs text-purple-200 font-mono shadow-inner">
                <span class="relative flex h-2.5 w-2.5">
                  <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-fuchsia-400 opacity-75"></span>
                  <span class="relative inline-flex rounded-full h-2.5 w-2.5 bg-fuchsia-500"></span>
                </span>
                SYS_STATUS: ONLINE &nbsp;|&nbsp; GENERATED: {{.GeneratedAt}}
            </div>
        </div>

        <div class="grid grid-cols-1 md:grid-cols-2 gap-6 mb-8">
            <div class="glass-panel rounded-2xl p-8 text-center transition-all duration-300">
                <h3 class="text-fuchsia-400/80 text-xs uppercase tracking-[0.2em] font-bold mb-2">Total Events Logged</h3>
                <p class="text-6xl font-black text-zinc-100 tracking-tighter drop-shadow-md">{{.TotalEvents}}</p>
            </div>
            <div class="glass-panel rounded-2xl p-8 border-l-4 border-l-red-500/80 text-center relative overflow-hidden transition-all duration-300 hover:shadow-[0_0_30px_rgba(239,68,68,0.15)]">
                <h3 class="text-red-400/80 text-xs uppercase tracking-[0.2em] font-bold mb-2">Critical Threats Detected</h3>
                <p class="text-6xl font-black text-red-500 tracking-tighter drop-shadow-md">{{.CriticalAlerts}}</p>
            </div>
        </div>

        <div class="grid grid-cols-1 lg:grid-cols-3 gap-6 mb-8">
            <div class="glass-panel rounded-2xl p-6 lg:col-span-2 flex flex-col">
                <div class="flex justify-between items-center mb-6">
                    <h3 class="text-fuchsia-400/80 text-xs uppercase tracking-[0.2em] font-bold">Risk Score Timeline</h3>
                    <span class="text-zinc-500 text-[10px] uppercase font-mono border border-zinc-800 px-2 py-1 rounded bg-zinc-900/50">LATEST 100 EVENTS</span>
                </div>
                <div class="relative flex-grow w-full h-64">
                    <canvas id="timelineChart"></canvas>
                </div>
            </div>

            <div class="glass-panel rounded-2xl p-6 lg:col-span-1 flex flex-col">
                <h3 class="text-fuchsia-400/80 text-xs uppercase tracking-[0.2em] font-bold mb-6 text-center">Threat Distribution</h3>
                <div class="relative flex-grow w-full flex justify-center items-center h-64">
                    <canvas id="riskDonut"></canvas>
                </div>
            </div>
        </div>

        <div class="glass-panel rounded-2xl overflow-hidden flex flex-col">
            <div class="bg-black/60 p-4 border-b border-fuchsia-900/30 flex justify-between items-center">
                <h3 class="text-fuchsia-400 text-xs uppercase tracking-[0.2em] font-bold pl-2">Forensic Telemetry Ledger</h3>
            </div>
            
            <div class="overflow-x-auto">
                <table class="w-full border-collapse table-fixed min-w-[900px]">
                    <thead>
                        <tr class="bg-zinc-950/90 text-zinc-400 text-[10px] uppercase tracking-widest border-b border-zinc-800/80">
                            <th class="p-4 text-center font-semibold w-16">ID</th>
                            <th class="p-4 text-center font-semibold w-32">Timestamp</th>
                            <th class="p-4 text-center font-semibold w-32">Action</th>
                            <th class="p-4 text-center font-semibold w-32">Risk Level</th>
                            <th class="p-4 text-left font-semibold w-auto">File Target</th>
                            <th class="p-4 text-right font-semibold w-24">Size</th>
                            <th class="p-4 text-center font-semibold w-32">SHA-256</th>
                        </tr>
                    </thead>
                    <tbody class="divide-y divide-zinc-800/40 text-sm">
                        {{range .Events}}
                        <tr class="hover:bg-zinc-800/40 transition-colors group border-l-2 border-l-transparent hover:border-l-fuchsia-500">
                            <td class="p-4 text-center text-zinc-500 font-mono text-xs">#{{.ID}}</td>
                            <td class="p-4 text-center text-zinc-400 font-mono text-xs whitespace-nowrap">{{.EventTime}}</td>
                            <td class="p-4 text-center font-semibold text-fuchsia-200/90 text-xs tracking-wider">{{.EventType}}</td>
                            <td class="p-4 text-center whitespace-nowrap">
                                <span class="inline-block px-2.5 py-1 rounded text-[9px] uppercase tracking-widest font-extrabold {{.BadgeColor}} transition-transform group-hover:scale-105">
                                    {{.RiskBadge}} ({{.RiskScore}})
                                </span>
                            </td>
                            <td class="p-4 text-left text-zinc-300 font-mono text-xs truncate" title="{{.FilePath}}">{{.FilePath}}</td>
                            <td class="p-4 text-right text-zinc-400 font-mono text-[11px] whitespace-nowrap">{{.FileSize}}</td>
                            <td class="p-4 text-center relative">
                                <div class="text-fuchsia-400/80 font-mono text-[10px] hash-cell cursor-pointer group-hover:text-fuchsia-400">
                                    {{.SHA256}}
                                </div>
                            </td>
                        </tr>
                        {{end}}
                    </tbody>
                </table>
            </div>
            {{if eq (len .Events) 0}}
            <div class="p-20 text-center text-zinc-600 uppercase tracking-[0.1em] text-sm font-semibold flex flex-col items-center">
                Awaiting forensic telemetry. No events recorded.
            </div>
            {{end}}
        </div>
    </div>

    <script>
        Chart.defaults.color = '#71717a';
        Chart.defaults.font.family = 'Outfit';
        Chart.defaults.font.size = 11;

        const riskData = {{.RiskDonutJSON}};
        const timeLabels = {{.TimelineLabels}};
        const timeScores = {{.TimelineRiskData}};

        new Chart(document.getElementById('riskDonut'), {
            type: 'doughnut',
            data: {
                labels: ['Safe (0)', 'Suspicious (1-20)', 'High (21-50)', 'Critical (51+)'],
                datasets: [{
                    data: riskData,
                    backgroundColor: ['#10b981', '#eab308', '#f97316', '#ef4444'],
                    borderColor: '#09090b', borderWidth: 4, hoverOffset: 4
                }]
            },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { position: 'bottom', labels: { color: '#a1a1aa', padding: 15, usePointStyle: true, pointStyle: 'circle' } } }, cutout: '75%' }
        });

        new Chart(document.getElementById('timelineChart'), {
            type: 'line',
            data: {
                labels: timeLabels,
                datasets: [{
                    label: 'Risk Score', data: timeScores, borderColor: '#d946ef', backgroundColor: 'rgba(217, 70, 239, 0.1)', borderWidth: 2, pointBackgroundColor: '#09090b', pointBorderColor: '#d946ef', pointBorderWidth: 2, pointRadius: 4, fill: true, tension: 0.4
                }]
            },
            options: { responsive: true, maintainAspectRatio: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, max: 100, grid: { color: 'rgba(63, 63, 70, 0.2)', borderDash: [5, 5] }, border: { display: false } }, x: { grid: { display: false }, ticks: { maxTicksLimit: 8 }, border: { color: 'rgba(63, 63, 70, 0.4)' } } }, interaction: { mode: 'nearest', axis: 'x', intersect: false } }
        });
    </script>
</body>
</html>
`

func GenerateHTMLDashboard(db *sql.DB, outputPath string) {
	log.Println("[Dashboard] Querying SQLite and cross-referencing baselines...")

	query := `
		SELECT e.id, e.event_type, e.file_path, e.event_time, e.risk_score,
		       IFNULL(b.sha256, 'N/A'), IFNULL(b.file_size, 0)
		FROM file_events e
		LEFT JOIN file_baselines b ON e.file_path = b.file_path
		ORDER BY e.event_time DESC 
		LIMIT 100;
	`
	rows, err := db.Query(query)
	if err != nil {
		log.Fatalf("[Dashboard-Error] Failed to query database: %v\n", err)
	}
	defer rows.Close()

	var data DashboardData
	data.GeneratedAt = time.Now().Format("Jan 02, 2006 • 15:04:05 MST")

	riskCounts := []int{0, 0, 0, 0}
	var tempLabels []string
	var tempScores []int

	for rows.Next() {
		var row EventRow
		var rawTime string
		var rawSize int64

		if err := rows.Scan(&row.ID, &row.EventType, &row.FilePath, &rawTime, &row.RiskScore, &row.SHA256, &rawSize); err != nil {
			continue
		}

		// LIVE METADATA INJECTION: If the DB returned N/A (because the file is newly created), calculate it on the fly!
		if row.SHA256 == "N/A" || row.SHA256 == "Unknown" {
			file, err := os.Open(row.FilePath)
			if err == nil {
				h := sha256.New()
				if _, err := io.Copy(h, file); err == nil {
					row.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
				}
				if info, err := file.Stat(); err == nil {
					rawSize = info.Size()
				}
				file.Close()
			} else {
				row.SHA256 = "Deleted / Locked"
			}
		}

		t, _ := time.Parse(time.RFC3339, rawTime)
		row.EventTime = t.Format("15:04:05")

		if rawSize == 0 {
			row.FileSize = "N/A"
		} else {
			row.FileSize = formatBytes(rawSize)
		}

		if row.RiskScore > 50 {
			row.RiskBadge = "CRITICAL"
			row.BadgeColor = "bg-red-500/10 text-red-400 border border-red-500/30"
			data.CriticalAlerts++
			riskCounts[3]++
		} else if row.RiskScore > 20 {
			row.RiskBadge = "HIGH"
			row.BadgeColor = "bg-orange-500/10 text-orange-400 border border-orange-500/30"
			data.CriticalAlerts++
			riskCounts[2]++
		} else if row.RiskScore > 0 {
			row.RiskBadge = "SUSPICIOUS"
			row.BadgeColor = "bg-yellow-500/10 text-yellow-400 border border-yellow-500/30"
			riskCounts[1]++
		} else {
			row.RiskBadge = "SAFE"
			row.BadgeColor = "bg-emerald-500/10 text-emerald-400 border border-emerald-500/30"
			riskCounts[0]++
		}

		tempLabels = append(tempLabels, t.Format("15:04"))
		tempScores = append(tempScores, row.RiskScore)

		data.Events = append(data.Events, row)
		data.TotalEvents++
	}

	var finalLabels []string
	var finalScores []int
	for i := len(tempLabels) - 1; i >= 0; i-- {
		finalLabels = append(finalLabels, tempLabels[i])
		finalScores = append(finalScores, tempScores[i])
	}

	jsonDonut, _ := json.Marshal(riskCounts)
	jsonLabels, _ := json.Marshal(finalLabels)
	jsonScores, _ := json.Marshal(finalScores)
	data.RiskDonutJSON = template.JS(jsonDonut)
	data.TimelineLabels = template.JS(jsonLabels)
	data.TimelineRiskData = template.JS(jsonScores)

	tmpl, err := template.New("dashboard").Parse(dashboardHTML)
	if err != nil {
		log.Fatalf("[Dashboard-Error] HTML parse fail: %v\n", err)
	}

	file, err := os.Create(outputPath)
	if err != nil {
		log.Fatalf("[Dashboard-Error] HTML write fail: %v\n", err)
	}
	defer file.Close()

	if err := tmpl.Execute(file, data); err != nil {
		log.Fatalf("[Dashboard-Error] Execution fail: %v\n", err)
	}
}
