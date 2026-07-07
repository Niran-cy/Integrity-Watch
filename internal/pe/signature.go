package pe

import (
	"os/exec"
	"strings"
	"syscall" // Required for hiding windows
)

type SignatureInfo struct {
	IsSigned bool
	Status   string
}

func VerifySignature(filePath string) SignatureInfo {
	cmdStr := `(Get-AuthenticodeSignature "` + filePath + `").Status.ToString()`
	cmd := exec.Command("powershell", "-NoProfile", "-Command", cmdStr)

	// FORCE WINDOWS TO HIDE THE CMD WINDOW
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}

	output, err := cmd.CombinedOutput()
	if err != nil {
		return SignatureInfo{IsSigned: false, Status: "UnknownError"}
	}

	status := strings.TrimSpace(string(output))
	if status == "Valid" {
		return SignatureInfo{IsSigned: true, Status: status}
	}
	if status == "" {
		status = "NotSigned"
	}
	return SignatureInfo{IsSigned: false, Status: status}
}
