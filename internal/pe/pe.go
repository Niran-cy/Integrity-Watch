package pe

import (
	"debug/pe"
	"fmt"
	"time"
)

// Info holds the extracted forensic artifacts from a Windows executable
type Info struct {
	IsExecutable      bool
	Machine           string
	CompileTime       time.Time
	NumberOfSections  uint16
	ImportedLibraries []string
}

// Analyze parses a file to see if it is a valid Windows PE (.exe, .dll, .sys)
// and extracts its internal headers.
func Analyze(path string) (*Info, error) {
	// Open the file using Go's built-in PE parser
	file, err := pe.Open(path)
	if err != nil {
		// If it throws an error, it's simply not a PE file (e.g., it's a .txt or .jpg)
		return &Info{IsExecutable: false}, nil
	}
	defer file.Close()

	info := &Info{
		IsExecutable:     true,
		NumberOfSections: file.FileHeader.NumberOfSections,
	}

	// 1. Determine Architecture
	switch file.FileHeader.Machine {
	case pe.IMAGE_FILE_MACHINE_I386:
		info.Machine = "x86 (32-bit)"
	case pe.IMAGE_FILE_MACHINE_AMD64:
		info.Machine = "x64 (64-bit)"
	case pe.IMAGE_FILE_MACHINE_ARMNT:
		info.Machine = "ARM Thumb-2"
	case pe.IMAGE_FILE_MACHINE_ARM64:
		info.Machine = "ARM64"
	default:
		info.Machine = fmt.Sprintf("Unknown (0x%x)", file.FileHeader.Machine)
	}

	// 2. Extract Compilation Timestamp
	// Windows stores the compile time as a Unix timestamp (seconds since 1970)
	timestamp := int64(file.FileHeader.TimeDateStamp)
	info.CompileTime = time.Unix(timestamp, 0)

	// 3. Extract Imported DLLs (What Windows libraries does this program use?)
	imports, err := file.ImportedLibraries()
	if err == nil {
		info.ImportedLibraries = imports
	}

	return info, nil
}
