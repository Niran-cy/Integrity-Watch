package forensics

import (
	"path/filepath"
	"strings"
)

// Heuristics holds flags for suspicious traits found just by looking at the file path
type Heuristics struct {
	HasDoubleExtension bool
	IsHiddenExecutable bool
}

// AnalyzePath checks the file string for common malware naming conventions
func AnalyzePath(fullPath string) Heuristics {
	var h Heuristics

	fileName := strings.ToLower(filepath.Base(fullPath))
	parts := strings.Split(fileName, ".")

	// 1. Check for Double Extensions (e.g., invoice.pdf.exe)
	if len(parts) >= 3 {
		// The last part is the actual extension
		actualExt := parts[len(parts)-1]
		// The second to last part is the fake extension
		fakeExt := parts[len(parts)-2]

		// List of dangerous actual extensions
		dangerousExts := map[string]bool{"exe": true, "scr": true, "bat": true, "cmd": true, "vbs": true, "pif": true}
		// List of trusted "decoy" extensions
		decoyExts := map[string]bool{"pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "jpg": true, "png": true, "txt": true}

		if dangerousExts[actualExt] && decoyExts[fakeExt] {
			h.HasDoubleExtension = true
		}
	}

	return h
}
