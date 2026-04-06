# Forensic Artifact Collector 🔍

A modular Python script designed for Digital Forensics and Incident Response (DFIR). This tool safely automates the collection of cryptographic hashes, filesystem metadata, and deep file metadata using ExifTool, without modifying the source evidence.

## Features
- **Integrity First:** Calculates SHA-256 hashes of files in chunks to support massive files without memory exhaustion.
- **Deep Metadata:** Integrates with `ExifTool` to pull hidden metadata (Author, creation software, GPS data, etc.).
- **System Artifacts:** Extracts MAC times (Modified, Accessed, Created), permissions, and ownership data.
- **Forensically Sound:** Operates in strict read-only mode against target files. Output is air-gapped to a separate directory.
- **Comprehensive Logging:** Generates both console output and timestamped log files for chain-of-custody documentation.

## Prerequisites

This script uses standard Python 3 libraries, so no `pip install` is required. However, **ExifTool must be installed** on your system.

- **Debian/Ubuntu:** `sudo apt install libimage-exiftool-perl`
- **macOS:** `brew install exiftool`
- **Windows:** Download from the [ExifTool website](https://exiftool.org/) and add it to your System PATH.

## Usage

Run the script from the command line, specifying the target (file or directory) and the output directory.

## Output

The script will generate two files in your specified output directory:
collection_log_YYYYMMDD_HHMMSS.log: The operational log.
forensic_report_YYYYMMDD_HHMMSS.json: A structured JSON report containing all hashes and metadata.

```bash
python3 forensic_collector.py -t <TARGET_PATH> -o <OUTPUT_DIRECTORY>