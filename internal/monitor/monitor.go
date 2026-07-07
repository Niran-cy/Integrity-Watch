package monitor

import (
	"database/sql"
	"fmt"
	"log"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"fim-agent/internal/alert"
	"fim-agent/internal/config"
	"fim-agent/internal/db"
	"fim-agent/internal/forensics"
	"fim-agent/internal/pe"
	"fim-agent/internal/risk"
	"fim-agent/internal/threatintel"
	"fim-agent/internal/yara"

	"golang.org/x/sys/windows"
)

// actionMap translates Windows API action codes into human-readable strings
var actionMap = map[uint32]string{
	windows.FILE_ACTION_ADDED:            "CREATED",
	windows.FILE_ACTION_REMOVED:          "DELETED",
	windows.FILE_ACTION_MODIFIED:         "MODIFIED",
	windows.FILE_ACTION_RENAMED_OLD_NAME: "RENAMED_FROM",
	windows.FILE_ACTION_RENAMED_NEW_NAME: "RENAMED_TO",
}

// In-memory map to debounce rapid duplicate events from the Windows Kernel
var recentEvents sync.Map

// Start launches a concurrent monitoring goroutine for each configured path
func Start(cfg *config.Config, database *sql.DB) {
	for _, path := range cfg.MonitoredPaths {
		go watchPath(path, cfg, database)
	}
}

func watchPath(dir string, cfg *config.Config, database *sql.DB) {
	log.Printf("[Monitor] Attaching to Windows Kernel for directory: %s\n", dir)

	// Convert Go string directory path to a UTF16 pointer for the Windows API
	dirPtr, err := syscall.UTF16PtrFromString(dir)
	if err != nil {
		log.Printf("[Monitor-Error] Failed to convert path string %s: %v\n", dir, err)
		return
	}

	// Get a handle to the directory. FILE_FLAG_BACKUP_SEMANTICS is mandatory for directories.
	handle, err := windows.CreateFile(
		dirPtr,
		windows.FILE_LIST_DIRECTORY,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil,
		windows.OPEN_EXISTING,
		windows.FILE_FLAG_BACKUP_SEMANTICS,
		0,
	)
	// ... [Keep everything above this exactly the same] ...

	if err != nil {
		log.Printf("[Monitor-Error] CreateFile handle failed for %s: %v\n", dir, err)
		return
	}
	defer windows.CloseHandle(handle)

	// FIXED: Windows requires strict DWORD (4-byte) memory alignment for this buffer.
	// We allocate a uint32 slice to force 4-byte alignment, then safely cast it to a byte slice.
	alignedMem := make([]uint32, 2048) // 2048 * 4 = 8192 byte capacity
	buf := unsafe.Slice((*byte)(unsafe.Pointer(&alignedMem[0])), len(alignedMem)*4)

	notifyFilter := uint32(
		windows.FILE_NOTIFY_CHANGE_FILE_NAME |
			windows.FILE_NOTIFY_CHANGE_DIR_NAME |
			windows.FILE_NOTIFY_CHANGE_ATTRIBUTES |
			windows.FILE_NOTIFY_CHANGE_SIZE |
			windows.FILE_NOTIFY_CHANGE_LAST_WRITE,
	)

	for {
		// FIXED: Allocate bytesReturned on the heap using 'new' to prevent Go's
		// Garbage Collector from moving the stack while the kernel is blocked.
		bytesReturned := new(uint32)

		// Blocks and waits for kernel change events
		err := windows.ReadDirectoryChanges(
			handle,
			&buf[0],
			uint32(len(buf)),
			true,
			notifyFilter,
			bytesReturned,
			nil,
			0,
		)

		if err != nil {
			log.Printf("[Monitor-Error] Windows API kernel error on directory %s: %v\n", dir, err)
			time.Sleep(2 * time.Second)
			continue
		}

		if *bytesReturned == 0 {
			continue
		}

		offset := uint32(0)
		for {
			// Extract and point directly to the raw FileNotifyInformation memory block
			info := (*windows.FileNotifyInformation)(unsafe.Pointer(&buf[offset]))

			nameLen := info.FileNameLength / 2
			nameSlice := unsafe.Slice(&info.FileName, nameLen)
			fileName := syscall.UTF16ToString(nameSlice)

			fullPath := filepath.Join(dir, fileName)
			action := actionMap[info.Action]

			if !isIgnored(fullPath, cfg) {

				// --- DEBOUNCING LAYER ---
				now := time.Now()
				if lastTime, exists := recentEvents.Load(fullPath); exists {
					if now.Sub(lastTime.(time.Time)) < 2*time.Second {
						if info.NextEntryOffset == 0 {
							break
						}
						offset += info.NextEntryOffset
						continue
					}
				}
				recentEvents.Store(fullPath, now)

				log.Printf("[EVENT] %-12s | %s\n", action, fullPath)

				switch action {
				case "CREATED", "MODIFIED", "RENAMED_TO":
					go processForensics(fullPath, action, cfg, database)
				case "DELETED":
					err := db.SaveEvent(database, action, fullPath, 0)
					if err != nil {
						log.Printf("  -> [DB ERROR] Failed to record deletion event: %v\n", err)
					}
				}
			}

			if info.NextEntryOffset == 0 {
				break
			}
			offset += info.NextEntryOffset
		}
	}
}

// ... [Keep processForensics and isIgnored exactly the same] ...

func processForensics(path, action string, cfg *config.Config, database *sql.DB) {
	maxRetries := 5

	for i := 0; i < maxRetries; i++ {
		evidence, err := forensics.AnalyzeFile(path)
		if err == nil {
			var vtReport *threatintel.VTReport
			if evidence.Size > 0 {
				vtReport, _ = threatintel.CheckVirusTotal(evidence.SHA256, cfg.VirusTotalAPIKey)
			}
			// Run heuristic path checks
			pathHeuristics := forensics.AnalyzePath(path)

			// Scan for Alternate Data Streams
			hasADS := forensics.DetectADS(path)

			// Scan file bytes with YARA
			yaraMatches := yara.Scan(path, cfg)
			if len(yaraMatches) > 0 {
				log.Printf("  -> [!!! YARA MATCH !!!] Malware Signatures found: %v\n", yaraMatches)
			}

			// NEW: Check Digital Signature if the file is an executable
			isExecutable := false
			ext := strings.ToLower(filepath.Ext(path))
			if ext == ".exe" || ext == ".dll" {
				isExecutable = true
			}

			var sig pe.SignatureInfo
			if isExecutable {
				sig = pe.VerifySignature(path)
			}

			threatScore := risk.Calculate(evidence, vtReport, pathHeuristics, hasADS, yaraMatches, sig, isExecutable)
			log.Printf("  -> [ANALYSIS COMPLETE] Risk Score: %d/100 | Entropy: %.2f\n", threatScore, evidence.Entropy)

			// NEW: Trigger Native Windows Desktop Notification for threats!
			alert.SendWindowsToast("FIM Alert: "+action, filepath.Base(path)+fmt.Sprintf(" (Risk: %d)", threatScore), threatScore)

			// 2. Commit log record into SQLite DB
			err = db.SaveEvent(database, action, path, threatScore)
			if err != nil {
				log.Printf("  -> [DB ERROR] Failed to record alert to database: %v\n", err)
			} else {
				log.Println("  -> [DATABASE] Forensic event record written to table successfully.")
			}

			// --- NEW: PHASE 10 ALERTING ENGINE ---
			// If the score is higher than 20, immediately ping the SOC webhook
			if threatScore >= 20 {
				alert.SendHighRiskAlert(cfg.WebhookURL, action, evidence, threatScore)
			}

			// 3. Optional Executable Static Header Deep Parse...
			ext = strings.ToLower(filepath.Ext(path))
			if ext == ".exe" || ext == ".dll" {
				if peData, peErr := pe.Analyze(path); peErr == nil && peData.IsExecutable {
					log.Printf("  -> [PE STRUCTURE] Architecture: %s | Header Timestamp: %s\n", peData.Machine, peData.CompileTime.Format(time.RFC822))
				}
			}
			return
		}
		// Implement backing scale delays to avoid hitting OS locks during active writing streams
		time.Sleep(time.Millisecond * time.Duration(100*(i+1)))
	}
	log.Printf("  -> [WARNING] Analysis abandoned for %s. File is exclusively locked by another process.\n", path)
}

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
