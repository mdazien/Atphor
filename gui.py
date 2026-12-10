"""
gui.py
------
Simple desktop GUI for Atphor using Python's built-in `tkinter`.
Run: python gui.py
"""

import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, scrolledtext, ttk

from crypto_engine import (
    decrypt_file,
    decrypt_text,
    encrypt_file,
    encrypt_text,
    inspect_file_header,
    inspect_token_key_id,
)
from key_vault import KeyVault


class AtphorGUI(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Atphor — Simple Encryption & Persistent Key Vault")
        self.geometry("820x580")
        self.vault = KeyVault()

        top = tk.Frame(self, bg="#1e293b", pady=8)
        top.pack(fill="x")
        tk.Label(top, text="ATPHOR — Diploma Encryption Project", fg="white", bg="#1e293b", font=("Arial", 12, "bold")).pack(side="left", padx=12)
        self.status_lbl = tk.Label(top, text="", fg="#fbbf24", bg="#1e293b", font=("Arial", 10, "bold"))
        self.status_lbl.pack(side="right", padx=12)

        tabs = ttk.Notebook(self)
        tabs.pack(fill="both", expand=True, padx=10, pady=10)
        self.t_vault = ttk.Frame(tabs)
        self.t_text = ttk.Frame(tabs)
        self.t_file = ttk.Frame(tabs)
        self.t_logs = ttk.Frame(tabs)
        tabs.add(self.t_vault, text="1. Vault & Keys")
        tabs.add(self.t_text, text="2. Encrypt / Decrypt Text")
        tabs.add(self.t_file, text="3. Encrypt / Decrypt File")
        tabs.add(self.t_logs, text="4. Activity Log")

        self._build_vault_tab()
        self._build_text_tab()
        self._build_file_tab()
        self._build_logs_tab()
        self.refresh()

    def _build_vault_tab(self) -> None:
        f1 = ttk.Frame(self.t_vault)
        f1.pack(fill="x", padx=10, pady=8)
        ttk.Label(f1, text="Master Passphrase:").pack(side="left")
        self.pw_entry = ttk.Entry(f1, show="*", width=24)
        self.pw_entry.pack(side="left", padx=6)
        ttk.Button(f1, text="Init Vault", command=self.do_init).pack(side="left", padx=3)
        ttk.Button(f1, text="Unlock Vault", command=self.do_unlock).pack(side="left", padx=3)
        ttk.Button(f1, text="Reload (Reboot Test)", command=self.do_reload).pack(side="left", padx=3)

        f2 = ttk.Frame(self.t_vault)
        f2.pack(fill="x", padx=10, pady=4)
        ttk.Label(f2, text="New Key Label:").pack(side="left")
        self.label_entry = ttk.Entry(f2, width=24)
        self.label_entry.pack(side="left", padx=6)
        ttk.Button(f2, text="Generate & Save Key", command=self.do_new_key).pack(side="left", padx=3)

        self.keys_box = scrolledtext.ScrolledText(self.t_vault, height=16, font=("Consolas", 10))
        self.keys_box.pack(fill="both", expand=True, padx=10, pady=8)

    def _build_text_tab(self) -> None:
        bar = ttk.Frame(self.t_text)
        bar.pack(fill="x", padx=10, pady=8)
        ttk.Label(bar, text="Key ID:").pack(side="left")
        self.text_key_box = ttk.Combobox(bar, width=24, state="readonly")
        self.text_key_box.pack(side="left", padx=6)
        ttk.Button(bar, text="Encrypt Text", command=self.do_encrypt_text).pack(side="left", padx=4)
        ttk.Button(bar, text="Decrypt Token", command=self.do_decrypt_text).pack(side="left", padx=4)

        ttk.Label(self.t_text, text="Input (Plaintext or ATPHOR1 Token):").pack(anchor="w", padx=10)
        self.txt_in = scrolledtext.ScrolledText(self.t_text, height=8, font=("Consolas", 10))
        self.txt_in.pack(fill="both", expand=True, padx=10, pady=4)

        ttk.Label(self.t_text, text="Output:").pack(anchor="w", padx=10)
        self.txt_out = scrolledtext.ScrolledText(self.t_text, height=8, font=("Consolas", 10))
        self.txt_out.pack(fill="both", expand=True, padx=10, pady=6)

    def _build_file_tab(self) -> None:
        f = ttk.Frame(self.t_file)
        f.pack(fill="x", padx=10, pady=10)
        ttk.Label(f, text="Selected File:").grid(row=0, column=0, sticky="w")
        self.file_entry = ttk.Entry(f, width=52)
        self.file_entry.grid(row=0, column=1, padx=6)
        ttk.Button(f, text="Browse...", command=lambda: self._pick_file()).grid(row=0, column=2)

        ttk.Label(f, text="Key ID:").grid(row=1, column=0, sticky="w", pady=8)
        self.file_key_box = ttk.Combobox(f, width=26, state="readonly")
        self.file_key_box.grid(row=1, column=1, sticky="w", padx=6)

        btns = ttk.Frame(self.t_file)
        btns.pack(fill="x", padx=10)
        ttk.Button(btns, text="Encrypt File", command=self.do_encrypt_file).pack(side="left", padx=4)
        ttk.Button(btns, text="Decrypt & Verify File", command=self.do_decrypt_file).pack(side="left", padx=4)

        self.file_status = scrolledtext.ScrolledText(self.t_file, height=12, font=("Consolas", 10))
        self.file_status.pack(fill="both", expand=True, padx=10, pady=10)

    def _build_logs_tab(self) -> None:
        ttk.Button(self.t_logs, text="Refresh Logs", command=self.refresh).pack(anchor="e", padx=10, pady=6)
        self.logs_box = scrolledtext.ScrolledText(self.t_logs, font=("Consolas", 10))
        self.logs_box.pack(fill="both", expand=True, padx=10, pady=6)

    def _pick_file(self) -> None:
        if path := filedialog.askopenfilename():
            self.file_entry.delete(0, "end")
            self.file_entry.insert(0, path)

    def refresh(self) -> None:
        if not self.vault.is_initialized:
            self.status_lbl.config(text="Status: NOT INITIALIZED", fg="#fbbf24")
        elif self.vault.is_unlocked:
            self.status_lbl.config(text=f"Status: UNLOCKED ({len(self.vault.list_keys())} keys)", fg="#4ade80")
        else:
            self.status_lbl.config(text="Status: LOCKED", fg="#f87171")

        self.keys_box.delete("1.0", "end")
        choices = ["(Auto-create new key)"]
        for k in self.vault.list_keys():
            self.keys_box.insert("end", f"{k['key_id']} | {k['algorithm']} | {k['label']} | {k['created_at']}\n")
            choices.append(k["key_id"])

        self.text_key_box["values"] = choices
        self.file_key_box["values"] = choices
        self.text_key_box.current(0)
        self.file_key_box.current(0)

        self.logs_box.delete("1.0", "end")
        for line in self.vault.read_logs():
            self.logs_box.insert("end", line + "\n")

    def do_init(self) -> None:
        try:
            self.vault.initialize(self.pw_entry.get())
            self.refresh()
            messagebox.showinfo("Done", "Vault created and unlocked!")
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def do_unlock(self) -> None:
        try:
            n = self.vault.unlock(self.pw_entry.get())
            self.refresh()
            messagebox.showinfo("Unlocked", f"Loaded {n} key(s) from disk.")
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def do_reload(self) -> None:
        try:
            self.vault = KeyVault()
            n = self.vault.unlock(self.pw_entry.get(), is_reboot_test=True)
            self.refresh()
            messagebox.showinfo("Reboot Test Passed", f"Fresh vault reloaded {n} key(s) from disk!")
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def do_new_key(self) -> None:
        try:
            kid = self.vault.create_key(self.label_entry.get() or "default")
            self.label_entry.delete(0, "end")
            self.refresh()
            messagebox.showinfo("Key Created", f"Saved key: {kid}")
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def do_encrypt_text(self) -> None:
        try:
            sel = self.text_key_box.get()
            kid = self.vault.create_key("text") if sel.startswith("(") else sel
            tok = encrypt_text(self.txt_in.get("1.0", "end-1c"), self.vault.get_key(kid), kid)
            self.vault.log_event("ENCRYPT_TEXT", "SUCCESS", key_id=kid)
            self.txt_out.delete("1.0", "end")
            self.txt_out.insert("end", tok)
            self.refresh()
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def do_decrypt_text(self) -> None:
        tok = self.txt_in.get("1.0", "end-1c").strip()
        try:
            kid = inspect_token_key_id(tok)
            plain, _ = decrypt_text(tok, self.vault.get_key(kid))
            self.vault.log_event("DECRYPT_TEXT", "SUCCESS", key_id=kid)
            self.txt_out.delete("1.0", "end")
            self.txt_out.insert("end", plain)
            self.refresh()
        except Exception as exc:
            self.vault.log_event("DECRYPT_TEXT", "FAILED", detail=str(exc))
            self.refresh()
            messagebox.showerror("Decryption Failed", str(exc))

    def do_encrypt_file(self) -> None:
        src = self.file_entry.get().strip()
        if not src:
            return
        try:
            sel = self.file_key_box.get()
            kid = self.vault.create_key("file") if sel.startswith("(") else sel
            out = f"{src}.atphor"
            encrypt_file(src, out, self.vault.get_key(kid), kid)
            self.vault.log_event("ENCRYPT_FILE", "SUCCESS", key_id=kid, detail=Path(src).name)
            self.file_status.insert("end", f"[ENCRYPTED] {out} (key={kid})\n")
            self.refresh()
        except Exception as exc:
            messagebox.showerror("Error", str(exc))

    def do_decrypt_file(self) -> None:
        src = self.file_entry.get().strip()
        if not src:
            return
        try:
            hdr = inspect_file_header(src)
            kid = hdr["key_id"]
            out = str(Path(src).parent / f"decrypted_{hdr['filename']}")
            decrypt_file(src, out, self.vault.get_key(kid))
            self.vault.log_event("DECRYPT_FILE", "SUCCESS", key_id=kid, detail=Path(src).name)
            self.file_status.insert("end", f"[VERIFIED & RESTORED] {out}\n")
            self.refresh()
        except Exception as exc:
            self.vault.log_event("DECRYPT_FILE", "FAILED", detail=str(exc))
            self.refresh()
            messagebox.showerror("Tamper / Decrypt Error", str(exc))


if __name__ == "__main__":
    AtphorGUI().mainloop()
