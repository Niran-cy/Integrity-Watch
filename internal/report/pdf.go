package report

import (
	"crypto/sha256"
	"database/sql"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"syscall"
	"time"

	"github.com/jung-kurt/gofpdf"
)

// formatBytesSize is a helper for the PDF to keep units clean
func formatBytesSize(b int64) string {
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

func GeneratePDFReport(db *sql.DB, outputPath string) {
	log.Println("[PDF Engine] Compiling LANDSCAPE multi-section forensic intelligence report...")

	// LANDSCAPE ("L") format to fit all the extended metadata
	pdf := gofpdf.New("L", "mm", "A4", "")
	pdf.AddPage()

	// 1. Document Title Cover Banner
	pdf.SetFont("Arial", "B", 24)
	pdf.SetTextColor(40, 40, 40)
	pdf.CellFormat(277, 12, "Integrity Watch: Forensic Report", "", 1, "C", false, 0, "")

	pdf.SetFont("Arial", "I", 10)
	pdf.SetTextColor(120, 120, 120)
	pdf.CellFormat(277, 6, fmt.Sprintf("Generated: %s | System: Integrity Watch", time.Now().Format(time.RFC1123)), "", 1, "C", false, 0, "")
	pdf.Ln(10)

	// ==========================================
	// SECTION A: COMPLETE MONITORED ASSET INVENTORY
	// ==========================================
	pdf.SetFont("Arial", "B", 14)
	pdf.SetTextColor(124, 58, 237) // Purple Header
	pdf.CellFormat(277, 8, "Section A: Monitored Folder Asset Inventory (Extended Metadata)", "", 1, "L", false, 0, "")
	pdf.Ln(2)

	wA := []float64{40, 60, 15, 23, 23, 18, 98}

	pdf.SetFont("Arial", "B", 8)
	pdf.SetFillColor(243, 244, 246)
	pdf.SetTextColor(50, 50, 50)
	pdf.CellFormat(wA[0], 7, "File Name", "1", 0, "L", true, 0, "")
	pdf.CellFormat(wA[1], 7, "Directory Path", "1", 0, "L", true, 0, "")
	pdf.CellFormat(wA[2], 7, "Size", "1", 0, "R", true, 0, "")
	pdf.CellFormat(wA[3], 7, "Date Created", "1", 0, "C", true, 0, "")
	pdf.CellFormat(wA[4], 7, "Date Modified", "1", 0, "C", true, 0, "")
	pdf.CellFormat(wA[5], 7, "Perms", "1", 0, "C", true, 0, "")
	pdf.CellFormat(wA[6], 7, "SHA-256 Hash", "1", 1, "C", true, 0, "")

	baseQuery := `SELECT file_path, sha256 FROM file_baselines ORDER BY file_path ASC;`
	baseRows, err := db.Query(baseQuery)
	if err != nil {
		log.Printf("[PDF-Error] Baseline query lookup fault: %v\n", err)
		return
	}

	pdf.SetFont("Arial", "", 7)
	pdf.SetTextColor(0, 0, 0)
	for baseRows.Next() {
		var path, sha string
		baseRows.Scan(&path, &sha)

		info, err := os.Stat(path)
		var name, sizeStr, createdStr, modifiedStr, permStr string

		if err == nil {
			name = filepath.Base(path)
			sizeStr = formatBytesSize(info.Size())
			modifiedStr = info.ModTime().Format("02-Jan 15:04")
			permStr = info.Mode().String()

			createdStr = "Unknown"
			if stat, ok := info.Sys().(*syscall.Win32FileAttributeData); ok {
				ctime := time.Unix(0, stat.CreationTime.Nanoseconds())
				createdStr = ctime.Format("02-Jan 15:04")
			}
		} else {
			name = filepath.Base(path)
			sizeStr = "N/A"
			createdStr = "Deleted"
			modifiedStr = "Deleted"
			permStr = "N/A"
		}

		if len(name) > 32 {
			name = name[:29] + "..."
		}
		displayPath := filepath.Dir(path)
		if len(displayPath) > 45 {
			displayPath = "..." + displayPath[len(displayPath)-42:]
		}

		pdf.CellFormat(wA[0], 6, name, "1", 0, "L", false, 0, "")
		pdf.CellFormat(wA[1], 6, displayPath, "1", 0, "L", false, 0, "")
		pdf.CellFormat(wA[2], 6, sizeStr, "1", 0, "R", false, 0, "")
		pdf.CellFormat(wA[3], 6, createdStr, "1", 0, "C", false, 0, "")
		pdf.CellFormat(wA[4], 6, modifiedStr, "1", 0, "C", false, 0, "")
		pdf.CellFormat(wA[5], 6, permStr, "1", 0, "C", false, 0, "")

		pdf.SetFont("Courier", "", 6.5)
		pdf.CellFormat(wA[6], 6, sha, "1", 1, "C", false, 0, "")
		pdf.SetFont("Arial", "", 7)
	}
	baseRows.Close()
	pdf.Ln(15)

	// ==========================================
	// SECTION B: CHRONOLOGICAL FORENSIC TIMELINE LOG
	// ==========================================
	pdf.SetFont("Arial", "B", 14)
	pdf.SetTextColor(124, 58, 237)
	pdf.CellFormat(277, 8, "Section B: Real-Time Forensic Event Activity Log", "", 1, "L", false, 0, "")
	pdf.Ln(2)

	// New Expanded Layout for Section B: Total width = 277mm
	// ID(12), Time(30), Action(25), Threat(15), Target(97), Hash(98)
	wB := []float64{12, 30, 25, 15, 97, 98}
	pdf.SetFont("Arial", "B", 9)
	pdf.SetFillColor(243, 244, 246)
	pdf.SetTextColor(50, 50, 50)
	pdf.CellFormat(wB[0], 7, "Ev_ID", "1", 0, "C", true, 0, "")
	pdf.CellFormat(wB[1], 7, "Timestamp", "1", 0, "C", true, 0, "")
	pdf.CellFormat(wB[2], 7, "Action Type", "1", 0, "C", true, 0, "")
	pdf.CellFormat(wB[3], 7, "Threat", "1", 0, "C", true, 0, "")
	pdf.CellFormat(wB[4], 7, "Target Resource Location", "1", 0, "L", true, 0, "")
	pdf.CellFormat(wB[5], 7, "Live SHA-256 Hash", "1", 1, "C", true, 0, "")

	// We use LEFT JOIN to attempt grabbing the baseline hash, but we will calculate it live if missing
	eventQuery := `
		SELECT e.id, e.event_type, e.file_path, e.event_time, e.risk_score, IFNULL(b.sha256, 'N/A')
		FROM file_events e
		LEFT JOIN file_baselines b ON e.file_path = b.file_path
		ORDER BY e.event_time DESC LIMIT 100;
	`
	eventRows, err := db.Query(eventQuery)
	if err != nil {
		log.Printf("[PDF-Error] Events ledger query fault: %v\n", err)
		return
	}
	defer eventRows.Close()

	pdf.SetFont("Arial", "", 8)
	for eventRows.Next() {
		var id, risk int
		var action, path, rawTime, hash string
		eventRows.Scan(&id, &action, &path, &rawTime, &risk, &hash)

		// LIVE HASH INJECTION (Just like the HTML dashboard!)
		if hash == "N/A" || hash == "Unknown" {
			file, err := os.Open(path)
			if err == nil {
				h := sha256.New()
				if _, err := io.Copy(h, file); err == nil {
					hash = fmt.Sprintf("%x", h.Sum(nil))
				}
				file.Close()
			} else {
				hash = "Deleted / Locked"
			}
		}

		t, _ := time.Parse(time.RFC3339, rawTime)
		timeStr := t.Format("Jan 02 15:04:05")

		pdf.CellFormat(wB[0], 6, fmt.Sprintf("#%d", id), "1", 0, "C", false, 0, "")
		pdf.CellFormat(wB[1], 6, timeStr, "1", 0, "C", false, 0, "")
		pdf.CellFormat(wB[2], 6, action, "1", 0, "C", false, 0, "")

		if risk > 50 {
			pdf.SetTextColor(220, 38, 38)
			pdf.SetFont("Arial", "B", 8)
		} else if risk > 20 {
			pdf.SetTextColor(234, 179, 8)
		} else {
			pdf.SetTextColor(16, 185, 129)
		}
		pdf.CellFormat(wB[3], 6, fmt.Sprintf("%d/100", risk), "1", 0, "C", false, 0, "")

		pdf.SetTextColor(0, 0, 0)
		pdf.SetFont("Arial", "", 8)

		displayPath := path
		if len(displayPath) > 55 {
			displayPath = "..." + displayPath[len(displayPath)-52:]
		}
		pdf.CellFormat(wB[4], 6, displayPath, "1", 0, "L", false, 0, "")

		pdf.SetFont("Courier", "", 6.5)
		pdf.CellFormat(wB[5], 6, hash, "1", 1, "C", false, 0, "")
		pdf.SetFont("Arial", "", 8)
	}

	err = pdf.OutputFileAndClose(outputPath)
	if err != nil {
		log.Fatalf("[PDF-Engine Error] IO output compilation failure: %v\n", err)
	}
}
