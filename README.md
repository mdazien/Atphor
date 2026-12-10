# Atphor — Simple Pure-Python Encryption & Key Vault

A final-year Computer Engineering diploma project using ONLY Python standard library.

## How to Run
- Run tests: python -m unittest -v
- Launch Desktop GUI: python gui.py
- Or run CLI menu: python cli.py

## 2-Minute Viva Cheat Sheet (For All Team Members)
1. What does Atphor do?
   It encrypts text messages and files, creates unique 256-bit keys, and saves those keys securely on disk so you can still decrypt files after closing the app or rebooting the computer.
2. How does encryption work? (crypto_engine.py)
   It uses SHA-256 Counter Mode: we combine key + random 16-byte nonce + block counter, hash it with SHA-256 to create a keystream, and XOR it with the data.
3. How do you detect tampering?
   We use HMAC-SHA256 (Encrypt-then-MAC). Before decrypting, we verify the 32-byte HMAC tag. If even 1 byte was edited, decryption stops with TamperError.
4. Why is the key file not saved as plain JSON? (key_vault.py)
   Saving raw keys in plaintext lets anyone with disk access steal them. So we lock keys_vault.enc using a Master Passphrase stretched 100,000 times with PBKDF2-HMAC-SHA256.
5. How do keys survive crashes/reboots?
   Every new key is written to a temp file, flushed (os.fsync), and swapped atomically (os.replace) into ./atphor_vault/.
