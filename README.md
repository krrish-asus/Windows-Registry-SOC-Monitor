# Windows Registry SOC Monitoring System

## 🔍 Overview
This project simulates a lightweight SOC-level endpoint monitoring system that detects unauthorized Windows Registry modifications, persistence mechanisms, and security tampering.

## 🚨 Features
- Autorun persistence detection
- SHA256 hashing of executables
- Suspicious path detection
- Severity classification (Low / Medium / High)
- Baseline integrity comparison
- Structured logging system

## 🛠 Technologies Used
- Python
- winreg module
- hashlib
- Windows Registry

## 🧠 Detection Techniques
- Polling-based registry monitoring
- Baseline comparison
- Hash-based file integrity verification
- Suspicious location analysis

## 📊 SOC Relevance
Detects:
- Malware persistence techniques
- Defender tampering
- Unauthorized startup entries
- Registry configuration abuse

## ▶ How to Run
```bash
python main.py