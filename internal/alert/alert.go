package alert

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"fim-agent/internal/forensics"
)

// DiscordMessage represents the payload structure for a Discord Webhook Embed
type DiscordMessage struct {
	Username string  `json:"username"`
	Embeds   []Embed `json:"embeds"`
}

type Embed struct {
	Title       string  `json:"title"`
	Description string  `json:"description"`
	Color       int     `json:"color"` // Decimal color code
	Fields      []Field `json:"fields"`
	Footer      Footer  `json:"footer"`
}

type Field struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Inline bool   `json:"inline"`
}

type Footer struct {
	Text string `json:"text"`
}

// SendHighRiskAlert pushes a critical notification to a SOC webhook
func SendHighRiskAlert(webhookURL string, action string, evidence *forensics.FileEvidence, riskScore int) {
	if webhookURL == "" || webhookURL == "YOUR_WEBHOOK_URL_HERE" {
		return // Silently skip if the user hasn't configured a webhook
	}

	// 1. Determine the color based on the risk score (Red for Critical, Orange for High)
	color := 16711680 // Default Red
	alertLevel := "CRITICAL"
	if riskScore < 50 {
		color = 16744192 // Orange
		alertLevel = "HIGH"
	}

	// 2. Build the Alert Ticket
	payload := DiscordMessage{
		Username: "SOC FIM Agent",
		Embeds: []Embed{
			{
				Title:       fmt.Sprintf("🚨 %s THREAT DETECTED: %s", alertLevel, action),
				Description: fmt.Sprintf("**File:** `%s`", evidence.Path),
				Color:       color,
				Fields: []Field{
					{Name: "Risk Score", Value: fmt.Sprintf("**%d/100**", riskScore), Inline: true},
					{Name: "Entropy", Value: fmt.Sprintf("%.2f", evidence.Entropy), Inline: true},
					{Name: "File Size", Value: fmt.Sprintf("%d bytes", evidence.Size), Inline: true},
					{Name: "SHA-256 Hash", Value: fmt.Sprintf("`%s`", evidence.SHA256), Inline: false},
				},
				Footer: Footer{Text: fmt.Sprintf("Enterprise FIM Agent • %s", time.Now().Format(time.RFC822))},
			},
		},
	}

	// 3. Serialize and Send
	jsonData, err := json.Marshal(payload)
	if err != nil {
		log.Printf("[Alert-Error] Failed to marshal webhook payload: %v\n", err)
		return
	}

	resp, err := http.Post(webhookURL, "application/json", bytes.NewBuffer(jsonData))
	if err != nil {
		log.Printf("[Alert-Error] Webhook delivery failed: %v\n", err)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode == 204 || resp.StatusCode == 200 {
		log.Println("  -> [ALERT SENT] Successfully notified SOC channel via Webhook.")
	} else {
		log.Printf("  -> [ALERT ERROR] Webhook returned status: %d\n", resp.StatusCode)
	}
}
