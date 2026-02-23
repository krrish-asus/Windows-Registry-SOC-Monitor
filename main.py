import winreg
import json
import os
import time
import hashlib
from datetime import datetime
from config import MONITORED_KEYS

BASELINE_FILE = "baseline.json"
LOG_FILE = "logs.txt"

SUSPICIOUS_PATHS = ["AppData", "Temp", "Downloads"]


# -------------------------------
# SHA256 Hash Function
# -------------------------------
def calculate_sha256(file_path):
    try:
        if os.path.exists(file_path):
            sha256 = hashlib.sha256()
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
    except:
        return "Hash_Error"
    return "File_Not_Found"


# -------------------------------
# Get Registry Snapshot
# -------------------------------
def get_registry_snapshot():
    snapshot = {}

    for hive, path in MONITORED_KEYS:
        try:
            key = winreg.OpenKey(hive, path)
            values = {}
            i = 0

            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                    values[name] = value
                    i += 1
                except OSError:
                    break

            snapshot[path] = values
            winreg.CloseKey(key)

        except FileNotFoundError:
            snapshot[path] = {}

    return snapshot


# -------------------------------
# Create Baseline
# -------------------------------
def create_baseline():
    snapshot = get_registry_snapshot()
    with open(BASELINE_FILE, "w") as f:
        json.dump(snapshot, f, indent=4)
    print("✅ Baseline created successfully! - main.py:67")


# -------------------------------
# Logging System
# -------------------------------
def log_change(severity, message):
    log_entry = f"{datetime.now()} | {severity} | {message}"
    with open(LOG_FILE, "a") as f:
        f.write(log_entry + "\n")
    print(log_entry)


# -------------------------------
# Detection Logic
# -------------------------------
def analyze_entry(path, name, value):
    severity = "LOW"

    for suspicious in SUSPICIOUS_PATHS:
        if suspicious.lower() in value.lower():
            severity = "HIGH"

    hash_value = calculate_sha256(value)
    return severity, hash_value


def compare_snapshots(baseline, current):
    for path in baseline:

        base_values = baseline.get(path, {})
        curr_values = current.get(path, {})

        for name in curr_values:
            if name not in base_values:
                severity, hash_value = analyze_entry(path, name, curr_values[name])
                log_change(severity,
                           f"New entry in {path}: {name} -> {curr_values[name]} | SHA256: {hash_value}")

        for name in base_values:
            if name not in curr_values:
                log_change("MEDIUM",
                           f"Entry removed from {path}: {name}")

        for name in curr_values:
            if name in base_values and curr_values[name] != base_values[name]:
                severity, hash_value = analyze_entry(path, name, curr_values[name])
                log_change(severity,
                           f"Modified entry in {path}: {name} | New SHA256: {hash_value}")


# -------------------------------
# Monitoring Loop
# -------------------------------
def monitor_registry():

    if not os.path.exists(BASELINE_FILE):
        create_baseline()

    try:
        with open(BASELINE_FILE, "r") as f:
            baseline = json.load(f)
    except:
        print("⚠ Baseline corrupted. Recreating... - main.py:130")
        create_baseline()
        with open(BASELINE_FILE, "r") as f:
            baseline = json.load(f)

    print("🔍 Advanced Monitoring Started... Press Ctrl+C to stop. - main.py:135")

    while True:
        current_snapshot = get_registry_snapshot()
        compare_snapshots(baseline, current_snapshot)
        time.sleep(10)


if __name__ == "__main__":
    monitor_registry()