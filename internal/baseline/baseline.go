package baseline

import (
	"database/sql"
	"io/fs"
	"log"
	"path/filepath"
	"strings"
	"time"

	"fim-agent/internal/config"
	"fim-agent/internal/forensics"
)

// Scan creates the initial cryptographic baseline of all monitored directories
func Scan(cfg *config.Config, database *sql.DB) {
	log.Println("[Baseline] Starting integrity baseline scan. This may take a moment...")
	startTime := time.Now()
	var fileCount int

	for _, dir := range cfg.MonitoredPaths {
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
			// If we hit an OS permission error, just skip the file/folder
			if err != nil {
				return nil
			}

			if d.IsDir() {
				// Skip ignored directories entirely to save massive amounts of time
				for _, p := range cfg.IgnorePaths {
					if strings.Contains(path, p) {
						return filepath.SkipDir
					}
				}
				return nil
			}

			// Check our standard ignore rules (e.g., .tmp files)
			if isIgnored(path, cfg) {
				return nil
			}

			// 1. Analyze the file (Extract Hashes, Size, Entropy)
			evidence, err := forensics.AnalyzeFile(path)
			if err != nil {
				return nil // Skip locked files
			}

			// 2. Insert into the SQLite Baseline Table
			// Using INSERT OR REPLACE ensures we update the baseline if it already exists
			query := `
				INSERT OR REPLACE INTO file_baselines 
				(file_path, sha256, md5, file_size, modified_time, creation_time, extension)
				VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP, CURRENT_TIMESTAMP, ?);
			`
			_, err = database.Exec(query, path, evidence.SHA256, evidence.MD5, evidence.Size, filepath.Ext(path))
			if err == nil {
				fileCount++
			}

			return nil
		})

		if err != nil {
			log.Printf("[Baseline-Error] Failed to walk directory %s: %v\n", dir, err)
		}
	}

	duration := time.Since(startTime)
	log.Printf("  -> [BASELINE COMPLETE] Fingerprinted %d files in %v.\n", fileCount, duration)
}

// isIgnored reuses our noise-reduction logic to keep the baseline clean
func isIgnored(filePath string, cfg *config.Config) bool {
	ext := filepath.Ext(filePath)
	for _, e := range cfg.IgnoreExtensions {
		if strings.EqualFold(ext, e) {
			return true
		}
	}
	for _, p := range cfg.IgnorePaths {
		if strings.Contains(filePath, p) {
			return true
		}
	}
	return false
}
