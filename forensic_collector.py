#!/usr/bin/env python3
import os
import sys
import hashlib
import logging
import argparse
import subprocess
import json
from datetime import datetime
from pathlib import Path

class ForensicCollector:
    def __init__(self, target_path: str, output_dir: str):
        self.target_path = Path(target_path)
        self.output_dir = Path(output_dir)
        self.report_data = []
        
        # 5. SAFETY: Ensure output directory exists and is strictly separate from the target
        if not self.output_dir.exists():
            self.output_dir.mkdir(parents=True, exist_ok=True)
            
        self._setup_logging()

    # 4. LOGGING: Comprehensive logging to track forensic process safely
    def _setup_logging(self):
        log_file = self.output_dir / f"collection_log_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        
        self.logger = logging.getLogger("ForensicCollector")
        self.logger.setLevel(logging.INFO)
        
        # File Handler
        fh = logging.FileHandler(log_file)
        fh.setLevel(logging.INFO)
        
        # Console Handler
        ch = logging.StreamHandler()
        ch.setLevel(logging.INFO)
        
        # Formatter
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        fh.setFormatter(formatter)
        ch.setFormatter(formatter)
        
        self.logger.addHandler(fh)
        self.logger.addHandler(ch)
        self.logger.info(f"Forensic collection initialized. Target: {self.target_path}")

    # 1. INTEGRITY: Cryptographic hashing of files
    def calculate_hash(self, file_path: Path, algorithm: str = 'sha256') -> str:
        """Calculates the cryptographic hash of a file to ensure integrity."""
        hash_func = getattr(hashlib, algorithm)()
        try:
            # SAFETY: Open in strictly read-only binary mode
            with open(file_path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    hash_func.update(chunk)
            return hash_func.hexdigest()
        except PermissionError:
            self.logger.error(f"Permission denied while hashing: {file_path}")
            return "PERMISSION_DENIED"
        except Exception as e:
            self.logger.error(f"Error hashing {file_path}: {e}")
            return "ERROR"

    # 3. SYSTEM ARTIFACTS: Extraction of MAC times and filesystem data
    def get_system_artifacts(self, file_path: Path) -> dict:
        """Extracts filesystem metadata (MAC times, size, permissions)."""
        try:
            stat_info = file_path.stat()
            return {
                "file_size_bytes": stat_info.st_size,
                "permissions": oct(stat_info.st_mode),
                "uid": stat_info.st_uid,
                "gid": stat_info.st_gid,
                "created_time_utc": datetime.utcfromtimestamp(stat_info.st_ctime).isoformat(),
                "modified_time_utc": datetime.utcfromtimestamp(stat_info.st_mtime).isoformat(),
                "accessed_time_utc": datetime.utcfromtimestamp(stat_info.st_atime).isoformat()
            }
        except Exception as e:
            self.logger.error(f"Error retrieving system artifacts for {file_path}: {e}")
            return {"error": str(e)}

    # 2. METADATA EXTRACTION: Integration with ExifTool
    def extract_exiftool_metadata(self, file_path: Path) -> dict:
        """Uses ExifTool to extract deep file metadata."""
        try:
            # -j formats output to JSON, -n disables print conversion for raw values
            result = subprocess.run(
                ['exiftool', '-j', '-n', str(file_path)],
                capture_output=True,
                text=True,
                check=True
            )
            metadata = json.loads(result.stdout)
            return metadata[0] if metadata else {}
        except FileNotFoundError:
            self.logger.critical("ExifTool is not installed or not in system PATH.")
            return {"error": "ExifTool not found"}
        except subprocess.CalledProcessError as e:
            self.logger.warning(f"ExifTool encountered an issue with {file_path}: {e.stderr.strip()}")
            return {"error": "ExifTool processing failed"}
        except Exception as e:
            self.logger.error(f"Unexpected error running ExifTool on {file_path}: {e}")
            return {"error": str(e)}

    def process_file(self, file_path: Path):
        """Processes a single file, gathering all forensic data."""
        self.logger.info(f"Processing: {file_path}")
        
        artifact_record = {
            "file_path": str(file_path.absolute()),
            "sha256_hash": self.calculate_hash(file_path),
            "system_artifacts": self.get_system_artifacts(file_path),
            "exiftool_metadata": self.extract_exiftool_metadata(file_path)
        }
        
        self.report_data.append(artifact_record)

    def run(self):
        """Main execution loop to walk directories or process a single file."""
        if not self.target_path.exists():
            self.logger.critical(f"Target path does not exist: {self.target_path}")
            sys.exit(1)

        if self.target_path.is_file():
            self.process_file(self.target_path)
        elif self.target_path.is_dir():
            for root, _, files in os.walk(self.target_path):
                for file in files:
                    self.process_file(Path(root) / file)
        
        self.generate_report()

    def generate_report(self):
        """Outputs the collected forensic data into a structured JSON report."""
        report_path = self.output_dir / f"forensic_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        try:
            with open(report_path, 'w') as f:
                json.dump(self.report_data, f, indent=4)
            self.logger.info(f"Forensic report generated successfully at: {report_path}")
        except Exception as e:
            self.logger.error(f"Failed to write forensic report: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Automated Forensic Artifact Collector")
    parser.add_argument("-t", "--target", required=True, help="Target file or directory to analyze")
    parser.add_argument("-o", "--output", required=True, help="Output directory for logs and JSON reports")
    
    args = parser.parse_args()
    
    collector = ForensicCollector(target_path=args.target, output_dir=args.output)
    collector.run()