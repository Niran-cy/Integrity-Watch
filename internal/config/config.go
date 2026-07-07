package config

import (
	"encoding/json"
	"fmt"
	"os"
)

// Config represents the core settings for the FIM Agent
type Config struct {
	MonitoredPaths   []string `json:"monitored_paths"`
	IgnoreExtensions []string `json:"ignore_extensions"`
	IgnorePaths      []string `json:"ignore_paths"`
	MaxFileSizeBytes int64    `json:"max_file_size_bytes"`
	DBPath           string   `json:"db_path"`
	VirusTotalAPIKey string   `json:"virustotal_api_key"`
	YaraRulesPath    string   `json:"yara_rules_path"`
	WebhookURL       string   `json:"webhook_url"`
}

// Load reads the JSON configuration file and unmarshals it into the Config struct
func Load(path string) (*Config, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("failed to open config file: %w", err)
	}
	defer file.Close()

	var cfg Config
	decoder := json.NewDecoder(file)
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("failed to decode config JSON: %w", err)
	}

	return &cfg, nil
}
