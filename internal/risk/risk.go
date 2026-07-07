package risk

import (
	"fim-agent/internal/forensics"
	"fim-agent/internal/pe"
	"fim-agent/internal/threatintel"
)

// Calculate analyzes all forensic evidence and assigns a Threat Score from 0 to 100
func Calculate(evidence *forensics.FileEvidence, vtReport *threatintel.VTReport, pathHeuristics forensics.Heuristics, hasADS bool, yaraMatches []string, sig pe.SignatureInfo, isExecutable bool) int {
	score := 0

	// 1. Threat Intelligence (VirusTotal)
	if vtReport != nil && vtReport.Malicious > 0 {
		score += vtReport.Malicious * 15
	}

	// 2. Shannon Entropy
	if evidence.Entropy > 7.2 {
		score += 20 // Highly packed/encrypted
	} else if evidence.Entropy > 6.0 && evidence.Entropy <= 7.2 {
		score += 5
	}

	// 3. Double Extension Heuristics
	if pathHeuristics.HasDoubleExtension {
		score += 50
	}

	// 4. Alternate Data Streams (ADS)
	if hasADS {
		score += 60 // Massive red flag for hidden malware payloads
	}

	// 5. YARA Malware Signatures
	if len(yaraMatches) > 0 {
		score += 70 // Known malware string/byte pattern matched
	}

	// 6. Digital Signature Verification (NEW)
	// We only penalize executables (.exe, .dll). Text/Image files aren't expected to be signed.
	if isExecutable {
		if !sig.IsSigned {
			if sig.Status == "HashMismatch" || sig.Status == "NotTrusted" {
				score += 50 // Tampered file or fake certificate!
			} else {
				score += 20 // Standard unsigned executable
			}
		}
	}

	// Cap the score at 100
	if score > 100 {
		return 100
	}
	return score
}
