"""
cli.py
------
Simple interactive CLI menu for Atphor (easy to demo in Viva!).
Run: python cli.py
"""

import getpass
from pathlib import Path

from crypto_engine import (
    AtphorError,
    decrypt_file,
    decrypt_text,
    encrypt_file,
    encrypt_text,
    inspect_file_header,
    inspect_token_key_id,
)
from key_vault import KeyVault


def _pick_key(vault: KeyVault) -> str:
    keys = vault.list_keys()
    if keys:
        print("\nAvailable Keys:")
        for i, k in enumerate(keys, 1):
            print(f"  {i}. {k['key_id']} ({k['label']})")
    choice = input("Enter Key ID (or press Enter to auto-create a new key): ").strip()
    if not choice:
        label = input("Label for new key [default]: ").strip() or "default"
        return vault.create_key(label)
    return choice


def main() -> None:
    vault = KeyVault()
    print("=== ATPHOR: Simple Encryption & Persistent Key Vault ===")

    while True:
        status = "UNLOCKED" if vault.is_unlocked else ("LOCKED" if vault.is_initialized else "NOT SETUP")
        print(f"\n[Vault Status: {status}]")
        print("1. Initialize New Vault")
        print("2. Unlock Vault (loads saved keys after reboot)")
        print("3. Create New Key")
        print("4. List Saved Keys")
        print("5. Encrypt Text")
        print("6. Decrypt Text")
        print("7. Encrypt File")
        print("8. Decrypt File")
        print("9. View Activity Logs")
        print("0. Exit")

        cmd = input("Choose option: ").strip()
        try:
            if cmd == "1":
                pw = getpass.getpass("Set Master Passphrase (min 6 chars): ")
                vault.initialize(pw)
                print("[OK] Vault initialized and unlocked!")
            elif cmd == "2":
                pw = getpass.getpass("Enter Master Passphrase: ")
                count = vault.unlock(pw)
                print(f"[OK] Vault unlocked! Loaded {count} persistent key(s).")
            elif cmd == "3":
                label = input("Enter key label (e.g. notes): ").strip() or "default"
                kid = vault.create_key(label)
                print(f"[OK] Key created & saved to disk: {kid}")
            elif cmd == "4":
                keys = vault.list_keys()
                if not keys:
                    print("No keys found.")
                for k in keys:
                    print(f"  {k['key_id']} | {k['algorithm']} | {k['label']} | {k['created_at']}")
            elif cmd == "5":
                msg = input("Enter text to encrypt: ")
                kid = _pick_key(vault)
                token = encrypt_text(msg, vault.get_key(kid), kid)
                vault.log_event("ENCRYPT_TEXT", "SUCCESS", key_id=kid)
                print(f"\n[OK] Encrypted with key {kid}:\n{token}")
            elif cmd == "6":
                token = input("Paste ATPHOR1 token: ").strip()
                kid = inspect_token_key_id(token)
                try:
                    plain, _ = decrypt_text(token, vault.get_key(kid))
                    vault.log_event("DECRYPT_TEXT", "SUCCESS", key_id=kid)
                    print(f"\n[OK] Verified & Decrypted (key {kid}):\n{plain}")
                except Exception as exc:
                    vault.log_event("DECRYPT_TEXT", "FAILED", key_id=kid, detail=str(exc))
                    raise
            elif cmd == "7":
                src = input("Path to file to encrypt: ").strip()
                out = f"{src}.atphor"
                kid = _pick_key(vault)
                encrypt_file(src, out, vault.get_key(kid), kid)
                vault.log_event("ENCRYPT_FILE", "SUCCESS", key_id=kid, detail=Path(src).name)
                print(f"[OK] Encrypted file saved to: {out} (key {kid})")
            elif cmd == "8":
                src = input("Path to .atphor file: ").strip()
                hdr = inspect_file_header(src)
                kid = hdr["key_id"]
                out = str(Path(src).parent / f"decrypted_{hdr['filename']}")
                try:
                    decrypt_file(src, out, vault.get_key(kid))
                    vault.log_event("DECRYPT_FILE", "SUCCESS", key_id=kid, detail=Path(src).name)
                    print(f"[OK] Integrity verified! File restored to: {out}")
                except Exception as exc:
                    vault.log_event("DECRYPT_FILE", "FAILED", key_id=kid, detail=str(exc))
                    raise
            elif cmd == "9":
                for line in vault.read_logs():
                    print(" ", line)
            elif cmd == "0":
                print("Goodbye!")
                break
            else:
                print("Invalid choice.")
        except (AtphorError, FileNotFoundError, ValueError) as exc:
            print(f"[ERROR] {exc}")


if __name__ == "__main__":
    main()
