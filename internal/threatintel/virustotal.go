package threatintel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// VTReport holds the parsed threat intelligence data we care about
type VTReport struct {
	Malicious  int
	Suspicious int
	Undetected int
	Harmless   int
}

// VTResponse models the exact JSON structure returned by VirusTotal v3 API
type vtResponse struct {
	Data struct {
		Attributes struct {
			LastAnalysisStats struct {
				Malicious  int `json:"malicious"`
				Suspicious int `json:"suspicious"`
				Undetected int `json:"undetected"`
				Harmless   int `json:"harmless"`
			} `json:"last_analysis_stats"`
		} `json:"attributes"`
	} `json:"data"`
}

// CheckVirusTotal queries the VT API for a specific file hash
func CheckVirusTotal(hash, apiKey string) (*VTReport, error) {
	if apiKey == "" || apiKey == "YOUR_API_KEY_HERE" {
		return nil, fmt.Errorf("API key not configured")
	}

	url := fmt.Sprintf("https://www.virustotal.com/api/v3/files/%s", hash)

	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	// VirusTotal requires the API key in the headers
	req.Header.Add("x-apikey", apiKey)

	// Set a 10-second timeout so a slow network doesn't freeze our goroutine
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == 404 {
		return nil, fmt.Errorf("hash not found in VT database")
	}
	if resp.StatusCode == 429 {
		return nil, fmt.Errorf("rate limited by VT (Free tier allows 4/min)")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}

	var vtResp vtResponse
	if err := json.NewDecoder(resp.Body).Decode(&vtResp); err != nil {
		return nil, fmt.Errorf("failed to parse JSON: %v", err)
	}

	stats := vtResp.Data.Attributes.LastAnalysisStats
	return &VTReport{
		Malicious:  stats.Malicious,
		Suspicious: stats.Suspicious,
		Undetected: stats.Undetected,
		Harmless:   stats.Harmless,
	}, nil
}
