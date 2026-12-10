# ATPHOR — Authenticated Message Security

Final-year Diploma in Computer Engineering project written in Python 3.13+ (Standard Library only).

## Features
- Compact 22-character 128-bit cryptographic keys (masked in UI, never stored on disk).
- Short, portable `ATP1.` encrypted messages using SHA-256 Counter Mode + HMAC-SHA256.
- Cross-device decryption: anyone with the `ATP1.` message and Secret Key can decrypt on any device.
- Reboot-persistent encrypted message history in `./atphor_vault/history.json` (with safe JSON recovery and one-click Clear History).
- Automatic clipboard clearing on `Clear All` and `.gitignore` protection for safe GitHub publishing.

## Usage
- Desktop GUI: `python gui.py`
- Terminal CLI: `python cli.py`
- Unit Tests: `python -m unittest -v`
- Generate PDF Report: `python make_report.py`