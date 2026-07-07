package forensics

import (
	"log"
	"os/exec"
	"path/filepath"
	"strings"
)

// DetectADS checks if a file contains hidden Alternate Data Streams (ADS)
func DetectADS(filePath string) bool {
	// We use Go's os/exec to secretly run the Windows 'dir /r' command.
	// The '/r' flag forces Windows to reveal all hidden data streams attached to a file.
	cmd := exec.Command("cmd", "/c", "dir", "/r", filePath)

	output, err := cmd.CombinedOutput()
	if err != nil {
		return false
	}

	// Parse the terminal output
	lines := strings.Split(string(output), "\n")

	for _, line := range lines {
		// In Windows, data streams are tagged with ":$DATA"
		if strings.Contains(line, ":$DATA") {

			// We must ignore the default web-download stream ("Zone.Identifier")
			// and we ignore the standard file stream (which matches the exact file name)
			if !strings.Contains(line, "Zone.Identifier") && !strings.Contains(line, filepath.Base(filePath)+":$DATA") {

				// Clean up the string to show the analyst exactly what is hiding
				streamName := strings.TrimSpace(line)
				words := strings.Fields(streamName)
				if len(words) > 0 {
					streamName = words[len(words)-1]
				}

				log.Printf("  -> [!!! ADS DETECTED !!!] Hidden payload found: %s\n", streamName)
				return true
			}
		}
	}

	return false
}
