# 🛡️ Integrity Watch

> **Enterprise File Integrity Monitoring (FIM) & Micro-EDR Agent**

Integrity Watch is a lightweight, standalone cybersecurity solution built entirely in **Go (Golang)**. It functions as a **Micro Endpoint Detection and Response (Micro-EDR)** agent that continuously monitors critical directories, detects suspicious file activity in real time, calculates intelligent threat scores, and generates forensic evidence for incident analysis—all without relying on heavy cloud infrastructure.

---

## ✨ Features

### 🔍 Real-Time File Monitoring
- Monitor file creation, modification, deletion, and rename events instantly.
- Lightweight filesystem event hooking with minimal system overhead.

### 🧠 Intelligent Risk Engine
Every detected event is analyzed and assigned a **Threat Score (0–100)** based on multiple security indicators.

### 🦠 YARA Malware Detection
- Scan modified files using custom **YARA rules**.
- Detect known malware families and suspicious patterns.

### 🔐 Cryptographic Baselining
Create an immutable forensic baseline containing:

- SHA-256 Hash
- File Size
- Creation Timestamp
- Modification Timestamp
- File Metadata

All records are securely stored inside a local **SQLite** database.

### 📊 Heuristic Analysis

Integrity Watch performs advanced heuristic inspections including:

- **Shannon Entropy Analysis**
  - Detects encrypted or packed files commonly used by ransomware.

- **Alternate Data Streams (ADS) Detection**
  - Finds hidden payloads attached to legitimate files.

- **Double Extension Detection**
  - Flags suspicious filenames such as:
    ```
    invoice.pdf.exe
    salary.xlsx.scr
    ```

- **Digital Signature Verification**
  - Validates Windows Authenticode signatures.
  - Detects unsigned or potentially spoofed executables.

### 🌐 Threat Intelligence

- Automatically queries the **VirusTotal API**
- Cross-checks SHA-256 hashes against global malware databases
- Improves detection confidence using cloud intelligence

### 📈 Interactive Dashboard

Generate a modern HTML dashboard featuring:

- Threat distribution charts
- Event timelines
- Risk summaries
- Recent detections
- File statistics

### 📄 Enterprise PDF Reports

Generate professional forensic reports including:

- Complete asset inventory
- Chronological event ledger
- SHA-256 hashes
- File metadata
- Risk scores
- Timestamps
- Permissions

Optimized for **A4 Landscape** format.

### 🔔 Native Windows Notifications

Receive Windows Toast notifications whenever:

- High-risk files are detected
- Critical threats are identified
- Immediate action may be required

---

# ⚙️ Prerequisites

Before running Integrity Watch, ensure the following requirements are met.

| Requirement | Description |
|------------|-------------|
| Windows OS | Required for native notifications and Authenticode verification |
| Go | Required only when compiling from source |
| YARA Engine | Download **yara64.exe** and place it beside the executable |
| VirusTotal API Key | Required for cloud threat intelligence |

---

# 🚀 Installation

## 1. Clone Repository

```bash
git clone https://github.com/yourusername/integrity-watch.git
cd integrity-watch
```

---

## 2. Install Dependencies

```bash
go mod tidy
```

---

## 3. Build the Application

```bash
go build -ldflags="-s -w -H windowsgui" -o Integrity_Watch.exe cmd/fim_agent/main.go
```

### Build Flags

| Flag | Purpose |
|------|----------|
| `-s` | Strip debug symbols |
| `-w` | Remove DWARF information |
| `-H windowsgui` | Run silently without a console window |

---

# ⚙️ Initial Configuration

### Step 1

Launch:

```
Integrity_Watch.exe
```

---

### Step 2

The setup wizard will ask you to choose the directory to monitor.

---

### Step 3

A `config.json` file will automatically be created.

Example:

```json
{
    "api_key": "",
    "watch_directory": "C:\\Users\\Example\\Documents"
}
```

---

### Step 4

Paste your VirusTotal API Key into:

```json
api_key
```

Save the file.

---

### Step 5

Restart the application.

---

# 🖥️ Active Monitoring

Once launched, Integrity Watch will:

- Run quietly in the Windows System Tray
- Build an initial cryptographic baseline
- Store baseline information in SQLite
- Begin continuous monitoring
- Analyze every filesystem event
- Generate alerts for suspicious activity

---

# 💻 Using Integrity Watch

All interactions are performed through the **System Tray**.

### 🟢 Status Indicator

Displays:

- Monitoring Status
- Baseline Progress
- Agent Health

---

### 📊 Open Cyber Dashboard

Generate an interactive dashboard displaying:

- Threat Distribution
- Risk Levels
- Event Timeline
- Recent Alerts
- File Statistics

---

### 📄 Export PDF Incident Report

Generate an enterprise forensic report containing:

- File Hashes
- Risk Scores
- File Permissions
- Windows Timestamps
- Event Logs
- Complete Metadata

---

### 📁 Change Monitored Folder

Quickly switch monitoring to another directory without rebuilding the application.

---

# 🧠 Risk Engine Workflow

```
Filesystem Event
        │
        ▼
File Captured
        │
        ▼
SHA-256 Hash Generation
        │
        ▼
Heuristic Analysis
        │
        ├── Shannon Entropy
        ├── ADS Detection
        ├── Double Extension Detection
        ├── Digital Signature Verification
        └── Metadata Collection
        │
        ▼
YARA Scan
        │
        ▼
VirusTotal Lookup
        │
        ▼
Threat Score Calculation
        │
        ▼
SQLite Logging
        │
        ▼
Dashboard Update
        │
        ▼
Desktop Notification
```

---

# 🏗️ Architecture

## Backend

- Go (Golang)

## Database

- SQLite3 (`fim_forensics.db`)

## Dashboard

- HTML5
- TailwindCSS
- Chart.js

## PDF Engine

- gofpdf

## Windows Integration

- Windows API
- syscall
- systray
- toast.v1

---

# 📂 Project Structure

```
Integrity-Watch/
│
├── cmd/
│   └── fim_agent/
│
├── dashboard/
│
├── reports/
│
├── yara_rules/
│
├── config.json
├── fim_forensics.db
├── Integrity_Watch.exe
├── yara64.exe
│
└── README.md
```

---

# 🎯 Primary Capabilities

- ✅ Enterprise File Integrity Monitoring
- ✅ Real-Time Filesystem Monitoring
- ✅ Micro-EDR Functionality
- ✅ SHA-256 Baselining
- ✅ YARA Malware Detection
- ✅ VirusTotal Threat Intelligence
- ✅ Digital Signature Verification
- ✅ Alternate Data Stream Detection
- ✅ Double Extension Detection
- ✅ Shannon Entropy Analysis
- ✅ Interactive Dashboard
- ✅ Enterprise PDF Reporting
- ✅ Windows Toast Notifications
- ✅ SQLite Forensic Logging

---

# 📜 License

This project is intended for educational, research, and authorized internal security auditing purposes.

---

# ⚠️ Disclaimer

Integrity Watch is designed for defensive cybersecurity, digital forensics, and system monitoring. Always ensure you have proper authorization before monitoring any files, systems, or directories. The developers are not responsible for any misuse of this software.

---
