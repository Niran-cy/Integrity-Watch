package db

import (
	"database/sql"
	"fmt"
	"log"

	// This is the pure-Go SQLite driver. The underscore means we import it
	// for its side effects (registering the "sqlite" driver) without calling it directly.
	_ "modernc.org/sqlite"
)

// InitDB initializes the SQLite database and creates necessary tables
func InitDB(dbPath string) (*sql.DB, error) {
	log.Printf("Initializing SQLite database at %s...\n", dbPath)

	// Open the database (it will create the file if it doesn't exist)
	db, err := sql.Open("sqlite", dbPath+"?_pragma=busy_timeout(5000)")
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	// Ping ensures the database file is actually accessible and not locked
	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to connect to database: %w", err)
	}

	// Execute our table creation logic
	if err := createTables(db); err != nil {
		return nil, err
	}

	log.Println("Forensic database tables verified successfully.")
	return db, nil
}

// createTables defines the schema for our FIM agent
func createTables(db *sql.DB) error {
	query := `
	-- The baseline table stores the original state of all monitored files
	CREATE TABLE IF NOT EXISTS file_baselines (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		file_path TEXT UNIQUE NOT NULL,
		sha256 TEXT,
		md5 TEXT,
		file_size INTEGER,
		modified_time DATETIME,
		creation_time DATETIME,
		extension TEXT
	);

	-- The events table acts as our forensic timeline (Phase 11)
	CREATE TABLE IF NOT EXISTS file_events (
		id INTEGER PRIMARY KEY AUTOINCREMENT,
		event_type TEXT,
		file_path TEXT,
		event_time DATETIME DEFAULT CURRENT_TIMESTAMP,
		risk_score INTEGER
	);
	`

	_, err := db.Exec(query)
	if err != nil {
		return fmt.Errorf("failed to create tables: %w", err)
	}

	return nil
}

// SaveEvent logs a detected forensic change into the database
func SaveEvent(db *sql.DB, eventType, filePath string, riskScore int) error {
	query := `
	INSERT INTO file_events (event_type, file_path, risk_score)
	VALUES (?, ?, ?);
	`
	_, err := db.Exec(query, eventType, filePath, riskScore)
	if err != nil {
		return fmt.Errorf("failed to log event to db: %w", err)
	}
	return nil
}
