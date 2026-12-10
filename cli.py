"""
cli.py
------
Interactive Command-Line Interface for Atphor.
Run: python cli.py
"""

from crypto_engine import decrypt_message, encrypt_message, make_key
from history_store import HistoryStore


def main() -> None:
    store = HistoryStore()
    print("=== ATPHOR: Authenticated Message Security ===")
    print(f"Persistent Storage Ready ({len(store.items)} history record(s) loaded).")

    while True:
        print("\n1. Encrypt Message   2. Decrypt Message   3. Encrypted History   0. Exit")
        choice = input("Select option: ").strip()
        try:
            if choice == "1":
                msg = input("Enter message: ")
                key = input("Enter Secret Key (just press Enter to auto-generate): ").strip()
                if not key:
                    key = make_key()
                token = encrypt_message(msg, key)
                store.add("ENCRYPT", "OK", token)
                print(f"\nEncrypted Message : {token}")
                print(f"Secret Key (share securely, not saved): {key}")
            elif choice == "2":
                token = input("Paste Encrypted Message (ATP1...): ").strip()
                key = input("Enter Secret Key: ").strip()
                plain = decrypt_message(token, key)
                store.add("DECRYPT", "OK", token)
                print(f"\nVerified & Decrypted Message:\n{plain}")
            elif choice == "3":
                records = store.recent()
                if not records:
                    print("No history records found.")
                for h in records:
                    print(f"  {h['time']} | {h['action']:<7} | {h['status']:<4} | {h['token']}")
            elif choice == "0":
                print("Session closed.")
                break
            else:
                print("Invalid selection.")
        except ValueError as err:
            store.add("ERROR", "FAIL")
            print(f"[ERROR] {err}")


if __name__ == "__main__":
    main()