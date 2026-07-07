package forensics

import (
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"math"
	"os"
)

// FileEvidence holds the extracted forensic artifacts
type FileEvidence struct {
	Path    string
	Size    int64
	MD5     string
	SHA256  string
	Entropy float64
}

// AnalyzeFile extracts metadata, calculates cryptographic hashes, and determines file entropy
func AnalyzeFile(path string) (*FileEvidence, error) {
	// 1. Open the file in read-only mode
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()

	stat, err := file.Stat()
	if err != nil {
		return nil, err
	}

	// 2. Prepare our Hashers
	hashMD5 := md5.New()
	hashSHA256 := sha256.New()

	// A MultiWriter allows us to stream the file into both hashers simultaneously, saving I/O overhead
	multiWriter := io.MultiWriter(hashMD5, hashSHA256)

	// 3. Prepare Entropy counters
	byteCounts := make([]int64, 256) // To count occurrences of bytes 0-255
	buffer := make([]byte, 8192)     // Read the file in 8KB chunks
	var totalBytes int64

	// 4. Stream the file exactly once
	for {
		n, err := file.Read(buffer)
		if n > 0 {
			// Write to hashers
			_, _ = multiWriter.Write(buffer[:n])

			// Count bytes for entropy calculation
			for i := 0; i < n; i++ {
				byteCounts[buffer[i]]++
			}
			totalBytes += int64(n)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
	}

	// 5. Calculate Shannon Entropy
	var entropy float64
	if totalBytes > 0 {
		for _, count := range byteCounts {
			if count > 0 {
				p := float64(count) / float64(totalBytes)
				entropy -= p * math.Log2(p)
			}
		}
	}

	// 6. Return the compiled evidence
	return &FileEvidence{
		Path:    path,
		Size:    stat.Size(),
		MD5:     hex.EncodeToString(hashMD5.Sum(nil)),
		SHA256:  hex.EncodeToString(hashSHA256.Sum(nil)),
		Entropy: entropy,
	}, nil
}
