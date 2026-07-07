package main

import (
	"database/sql"
	_ "embed" // FIXED: Removed duplicate embed import below
	"encoding/json"
	"log"
	"os"
	"os/exec"

	"github.com/getlantern/systray"
	"github.com/sqweek/dialog"

	"fim-agent/internal/baseline"
	"fim-agent/internal/config"
	"fim-agent/internal/db"
	"fim-agent/internal/monitor"
	"fim-agent/internal/report"
)

//go:embed icon.png
var trayIcon []byte

var globalDB *sql.DB
var globalCfg *config.Config

// FIXED: Completed the function signature with parameters and an opening brace
func saveConfig(path string, cfg *config.Config) {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err == nil {
		os.WriteFile(path, data, 0644)
	}
}

func main() {
	// Launch the application entirely in the Windows System Tray
	systray.Run(onReady, onExit)
}

func onReady() {
	systray.SetIcon(trayIcon)
	systray.SetTitle("Integrity Watch")
	systray.SetTooltip("Enterprise File Integrity Monitor")

	// Create System Tray Menu
	// FIXED: Declared mStatus so the code can compile
	mStatus := systray.AddMenuItem("Status: Initializing...", "")
	systray.AddSeparator()

	mDashboard := systray.AddMenuItem("Open Cyber Dashboard", "")
	mExportPDF := systray.AddMenuItem("Export PDF Incident Report", "")
	systray.AddSeparator()

	mChangeFolder := systray.AddMenuItem("Change Monitored Folder", "")
	mQuit := systray.AddMenuItem("Exit Monitor", "")

	cfgPath := "config.json"
	cfg, err := config.Load(cfgPath)

	// FIXED: If config file exists but MonitoredPaths is empty, preserve the rest of the file (API Keys)
	if err != nil || len(cfg.MonitoredPaths) == 0 {
		mStatus.SetTitle("Status: Awaiting Setup")

		dialog.Message("%s", "Welcome to Integrity Watch.\n\nPlease select the directory you want to monitor.").Title("First Launch Setup").Info()

		directory, errBrowse := dialog.Directory().Title("Select Folder to Monitor").Browse()
		if errBrowse != nil {
			systray.Quit()
			return
		}

		if err != nil {
			// File completely missing, generate default
			cfg = &config.Config{
				MonitoredPaths: []string{directory},
				DBPath:         "fim_forensics.db",
			}
		} else {
			// File exists, just append the new path so we don't wipe out the VirusTotal key!
			cfg.MonitoredPaths = []string{directory}
		}

		saveConfig(cfgPath, cfg)
		dialog.Message("Success! Monitoring activated for:\n%s", directory).Title("Setup Complete").Info()
	}

	globalCfg = cfg

	database, err := db.InitDB(globalCfg.DBPath)
	if err != nil {
		log.Fatalf("Database error: %v", err)
	}
	globalDB = database

	go func() {
		mStatus.SetTitle("Status: Generating Baseline...")
		baseline.Scan(globalCfg, globalDB)

		mStatus.SetTitle("Status: Actively Monitoring")
		monitor.Start(globalCfg, globalDB)
	}()

	go func() {
		for {
			select {
			case <-mDashboard.ClickedCh:
				report.GenerateHTMLDashboard(globalDB, "fim_dashboard.html")
				exec.Command("cmd", "/c", "start", "fim_dashboard.html").Start()

			case <-mExportPDF.ClickedCh:
				report.GeneratePDFReport(globalDB, "Incident_Report.pdf")
				exec.Command("cmd", "/c", "start", "Incident_Report.pdf").Start()

			case <-mChangeFolder.ClickedCh:
				directory, err := dialog.Directory().Title("Select New Folder to Monitor").Browse()
				if err == nil {
					globalCfg.MonitoredPaths = []string{directory}
					saveConfig(cfgPath, globalCfg)
					dialog.Message("%s", "Folder updated! Please restart Integrity Watch.").Title("Folder Changed").Info()
					systray.Quit()
				}

			case <-mQuit.ClickedCh:
				systray.Quit()
			}
		}
	}()
}

func onExit() {
	if globalDB != nil {
		globalDB.Close()
	}
	os.Exit(0)
}
