package report

import (
	"database/sql"
	"fmt"
	"log"
	"time"
)

// PrintConsoleReport queries the SQLite database and generates a formatted ASCII table
func PrintConsoleReport(db *sql.DB) {
	query := `
		SELECT id, event_type, file_path, event_time, risk_score 
		FROM file_events 
		ORDER BY event_time DESC 
		LIMIT 20;
	`
	rows, err := db.Query(query)
	if err != nil {
		log.Fatalf("Failed to query database: %v\n", err)
	}
	defer rows.Close()

	fmt.Println("\n============================================================================================================")
	fmt.Println("                            🛡️  FIM FORENSIC EVENT TIMELINE (LATEST 20)  🛡️                             ")
	fmt.Println("============================================================================================================")
	fmt.Printf("%-5s | %-12s | %-10s | %-20s | %s\n", "ID", "EVENT", "RISK", "TIMESTAMP", "FILE PATH")
	fmt.Println("------------------------------------------------------------------------------------------------------------")

	count := 0
	for rows.Next() {
		var id, risk int
		var eventType, filePath, eventTime string

		if err := rows.Scan(&id, &eventType, &filePath, &eventTime, &risk); err != nil {
			log.Printf("Row parsing error: %v\n", err)
			continue
		}

		// Format the timestamp nicely
		t, _ := time.Parse(time.RFC3339, eventTime)
		timeStr := t.Format("Jan 02 15:04:05")

		// Create a visual risk indicator
		riskVisual := "🟢 LOW"
		if risk > 50 {
			riskVisual = "🔴 CRIT"
		} else if risk > 20 {
			riskVisual = "🟠 HIGH"
		} else if risk > 0 {
			riskVisual = "🟡 MED"
		}

		// Truncate massively long file paths for the console table
		if len(filePath) > 55 {
			filePath = "..." + filePath[len(filePath)-52:]
		}

		fmt.Printf("%-5d | %-12s | %-10s | %-20s | %s\n", id, eventType, riskVisual, timeStr, filePath)
		count++
	}

	if count == 0 {
		fmt.Println("                  No forensic events recorded yet. The baseline is clean.")
	}
	// FIXED: Removed the redundant '\n' from the string
	fmt.Println("============================================================================================================")

}
