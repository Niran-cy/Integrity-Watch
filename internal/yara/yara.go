package yara

import (
	"bytes"
	"fim-agent/internal/config"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall" // Required for hiding windows
)

func Scan(filePath string, cfg *config.Config) []string {
	yaraExe := "yara64.exe"

	if _, err := os.Stat(yaraExe); err == nil {
		yaraExe = "./yara64.exe"
	} else {
		if _, err := exec.LookPath(yaraExe); err != nil {
			return nil
		}
	}

	rulesPath := cfg.YaraRulesPath
	if rulesPath == "" {
		rulesPath = "./rules/malware.yar"
	}

	info, err := os.Stat(rulesPath)
	if err == nil && info.IsDir() {
		rulesPath = filepath.Join(rulesPath, "malware.yar")
	}

	cmd := exec.Command(yaraExe, rulesPath, filePath)

	// FORCE WINDOWS TO HIDE THE CMD WINDOW
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}

	var out bytes.Buffer
	cmd.Stdout = &out

	err = cmd.Run()
	if err != nil {
		return nil
	}

	output := out.String()
	var matches []string
	lines := strings.Split(output, "\n")
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.Fields(line)
		if len(parts) > 0 {
			matches = append(matches, parts[0])
		}
	}
	return matches
}
