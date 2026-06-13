"""
Download Dataset from Google Drive
====================================
Downloads and extracts the phishing dataset.
Skips if already downloaded/extracted.

Usage:
    python download_dataset.py
"""

import os
import sys
import zipfile
from pathlib import Path

DATASET_GDRIVE_ID = "18ZZHsCeMmF9HKTaL_yd41oJ_3Fgk0gWE"
DATA_DIR = Path(__file__).resolve().parent.parent / "data"


def download():
    dataset_path = DATA_DIR / "dataset.zip"
    extract_dir = DATA_DIR / "extracted"

    DATA_DIR.mkdir(exist_ok=True)

    # Checkpoint: already extracted
    if extract_dir.exists() and any(extract_dir.iterdir()):
        print(f"[✓] Dataset already extracted at: {extract_dir}")
        print("    Delete this folder to re-download.")
        return

    # Checkpoint: ZIP already downloaded
    if dataset_path.exists():
        print(f"[✓] ZIP already downloaded: {dataset_path}")
    else:
        print("[↓] Downloading dataset from Google Drive...")
        try:
            import gdown
        except ImportError:
            print("  Installing gdown...")
            os.system(f"{sys.executable} -m pip install gdown")
            import gdown

        url = f"https://drive.google.com/uc?id={DATASET_GDRIVE_ID}"
        gdown.download(url, str(dataset_path), quiet=False, fuzzy=True)

        if not dataset_path.exists():
            print("[✗] Download failed. Download manually from:")
            print(f"    https://drive.google.com/file/d/{DATASET_GDRIVE_ID}/view")
            print(f"    Save as: {dataset_path}")
            sys.exit(1)

        print(f"[✓] Downloaded: {dataset_path} ({dataset_path.stat().st_size / 1e6:.1f} MB)")

    # Extract
    print("[↳] Extracting ZIP...")
    extract_dir.mkdir(exist_ok=True)
    with zipfile.ZipFile(str(dataset_path), "r") as z:
        z.extractall(str(extract_dir))
    print(f"[✓] Extracted to: {extract_dir}")


if __name__ == "__main__":
    download()
