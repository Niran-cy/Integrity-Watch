package alert

import (
	"fmt"
	"log"

	"gopkg.in/toast.v1"
)

// SendWindowsToast triggers a native Windows 10/11 desktop notification
func SendWindowsToast(title, message string, riskScore int) {
	// Only send popups for Suspicious or High risk events to prevent spamming the user
	if riskScore < 20 {
		return
	}

	notification := toast.Notification{
		AppID:   "Integrity Watch",
		Title:   title,
		Message: message,
		Actions: []toast.Action{
			{Type: "protocol", Label: "Acknowledge", Arguments: ""},
		},
	}

	err := notification.Push()
	if err != nil {
		log.Printf("[Toast Error] Could not send Windows notification: %v\n", err)
	} else {
		fmt.Println("  -> [SYSTEM ALERT] Native Windows notification sent.")
	}
}
