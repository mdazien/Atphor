"""
gui.py
------
Desktop Application for Atphor (built-in Python tkinter).
Run: python gui.py
"""

import tkinter as tk
from tkinter import messagebox, scrolledtext, ttk

from crypto_engine import decrypt_message, encrypt_message, make_key
from history_store import HistoryStore


class AtphorGUI(tk.Tk):
    def __init__(self) -> None:
        super().__init__()
        self.title("Atphor — Authenticated Message Security")
        self.geometry("760x560")
        self.store = HistoryStore()

        top = tk.Frame(self, bg="#0f172a", pady=10)
        top.pack(fill="x")
        tk.Label(
            top,
            text="ATPHOR — Authenticated Message Encryption",
            fg="white",
            bg="#0f172a",
            font=("Segoe UI", 12, "bold"),
        ).pack(side="left", padx=14)
        self.count_lbl = tk.Label(
            top, text="", fg="#4ade80", bg="#0f172a", font=("Segoe UI", 10, "bold")
        )
        self.count_lbl.pack(side="right", padx=14)

        self.tabs = ttk.Notebook(self)
        self.tabs.pack(fill="both", expand=True, padx=10, pady=8)
        self.t_main = ttk.Frame(self.tabs)
        self.t_hist = ttk.Frame(self.tabs)
        self.tabs.add(self.t_main, text="1. Encrypt / Decrypt")
        self.tabs.add(self.t_hist, text="2. Encrypted History")

        self._build_main_tab()
        self._build_history_tab()

        self.info_bar = tk.Label(
            self,
            text="Ready. Secret keys remain hidden and are never saved on disk.",
            fg="#1e40af",
            font=("Segoe UI", 9, "bold"),
        )
        self.info_bar.pack(anchor="w", padx=12, pady=(0, 8))
        self.refresh_history()

    def _build_main_tab(self) -> None:
        tk.Label(self.t_main, text="Plaintext Message:", font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=10, pady=(8, 0))
        self.plain_box = scrolledtext.ScrolledText(self.t_main, height=6, font=("Consolas", 10))
        self.plain_box.pack(fill="both", expand=True, padx=10, pady=4)

        krow = ttk.Frame(self.t_main)
        krow.pack(fill="x", padx=10, pady=6)
        tk.Label(krow, text="Secret Key:", font=("Segoe UI", 10, "bold")).pack(side="left")
        self.key_entry = ttk.Entry(krow, width=28, show="*", font=("Consolas", 10))
        self.key_entry.pack(side="left", padx=6)

        self.show_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(krow, text="Show", variable=self.show_var, command=self._toggle_key).pack(side="left", padx=2)
        ttk.Button(krow, text="Generate Key", command=self.do_new_key).pack(side="left", padx=3)
        ttk.Button(krow, text="Copy Key", command=lambda: self._copy(self.key_entry.get(), "Secret Key copied to clipboard.")).pack(side="left", padx=3)
        ttk.Button(krow, text="Clear All", command=self.do_clear).pack(side="left", padx=3)

        brow = ttk.Frame(self.t_main)
        brow.pack(fill="x", padx=10, pady=4)
        tk.Button(
            brow, text="Encrypt  ↓", bg="#0284c7", fg="white", font=("Segoe UI", 10, "bold"), padx=14, pady=4, command=self.do_encrypt
        ).pack(side="left", padx=(0, 8))
        tk.Button(
            brow, text="Decrypt  ↑", bg="#0f766e", fg="white", font=("Segoe UI", 10, "bold"), padx=14, pady=4, command=self.do_decrypt
        ).pack(side="left", padx=(0, 8))
        ttk.Button(
            brow, text="Copy Encrypted", command=lambda: self._copy(self.enc_box.get("1.0", "end-1c"), "Encrypted Message copied to clipboard.")
        ).pack(side="right")

        tk.Label(self.t_main, text="Encrypted Message (ATP1...):", font=("Segoe UI", 10, "bold")).pack(anchor="w", padx=10)
        self.enc_box = scrolledtext.ScrolledText(self.t_main, height=6, font=("Consolas", 10))
        self.enc_box.pack(fill="both", expand=True, padx=10, pady=(4, 8))

    def _build_history_tab(self) -> None:
        top = ttk.Frame(self.t_hist)
        top.pack(fill="x", padx=10, pady=8)
        tk.Label(
            top,
            text="Persistent Encrypted History (Zero Keys or Plaintexts Stored):",
            font=("Segoe UI", 9, "bold"),
        ).pack(side="left")
        ttk.Button(top, text="Clear History", command=self.do_clear_history).pack(side="right", padx=(4, 0))
        ttk.Button(top, text="Refresh & Sync Storage", command=self.do_sync).pack(side="right")

        self.hist_list = tk.Listbox(self.t_hist, font=("Consolas", 9), height=16)
        self.hist_list.pack(fill="both", expand=True, padx=10, pady=4)

        ttk.Button(self.t_hist, text="Load Selected Message to Decrypt", command=self.do_load_selected).pack(pady=8)

    def _toggle_key(self) -> None:
        self.key_entry.config(show="" if self.show_var.get() else "*")

    def _copy(self, text: str, msg: str) -> None:
        clean = text.strip()
        if not clean:
            self.info_bar.config(text="Nothing to copy.", fg="#b91c1c")
            return
        self.clipboard_clear()
        self.clipboard_append(clean)
        self.update()
        self.info_bar.config(text=msg, fg="#15803d")

    def do_new_key(self) -> None:
        self.key_entry.delete(0, "end")
        self.key_entry.insert(0, make_key())
        self.info_bar.config(text="New 22-character key generated. Copy and share it securely with your recipient.", fg="#1e40af")

    def do_clear(self) -> None:
        self.plain_box.delete("1.0", "end")
        self.key_entry.delete(0, "end")
        self.enc_box.delete("1.0", "end")
        self.clipboard_clear()
        self.update()
        self.info_bar.config(text="Fields and clipboard cleared.", fg="#1e40af")

    def do_encrypt(self) -> None:
        msg = self.plain_box.get("1.0", "end-1c")
        if not msg:
            messagebox.showwarning("Empty Input", "Please enter a message to encrypt.")
            return
        key = self.key_entry.get().strip()
        if not key:
            key = make_key()
            self.key_entry.insert(0, key)
        try:
            token = encrypt_message(msg, key)
            self.enc_box.delete("1.0", "end")
            self.enc_box.insert("end", token)
            self.store.add("ENCRYPT", "OK", token)
            self.refresh_history()
            self.info_bar.config(text="Encrypted successfully. Share both the ATP1 message and Secret Key with your recipient.", fg="#15803d")
        except ValueError as err:
            messagebox.showerror("Encryption Error", str(err))

    def do_decrypt(self) -> None:
        token = self.enc_box.get("1.0", "end-1c").strip()
        key = self.key_entry.get().strip()
        try:
            plain = decrypt_message(token, key)
            self.plain_box.delete("1.0", "end")
            self.plain_box.insert("end", plain)
            self.store.add("DECRYPT", "OK", token)
            self.refresh_history()
            self.info_bar.config(text="Integrity verified and message decrypted.", fg="#15803d")
        except ValueError as err:
            self.store.add("DECRYPT", "FAIL", token)
            self.refresh_history()
            messagebox.showerror("Verification Failed", str(err))

    def refresh_history(self) -> None:
        self._recent = self.store.recent()
        self.count_lbl.config(text=f"History Records: {len(self.store.items)}")
        self.hist_list.delete(0, "end")
        for h in self._recent:
            self.hist_list.insert("end", f"{h['time']} | {h['action']:<7} | {h['status']:<4} | {h['token']}")

    def do_load_selected(self) -> None:
        sel = self.hist_list.curselection()
        if not sel:
            return
        tok = self._recent[sel[0]].get("token", "")
        if tok:
            self.enc_box.delete("1.0", "end")
            self.enc_box.insert("end", tok)
            self.tabs.select(0)
            self.info_bar.config(text="Encrypted message loaded. Enter the Secret Key and click Decrypt.", fg="#1e40af")

    def do_clear_history(self) -> None:
        if messagebox.askyesno("Clear History", "Delete all saved encrypted history records?"):
            self.store.clear()
            self.refresh_history()
            self.info_bar.config(text="Saved history cleared.", fg="#1e40af")

    def do_sync(self) -> None:
        self.store = HistoryStore()
        self.refresh_history()
        messagebox.showinfo("Storage Synced", f"Verified persistent storage: {len(self.store.items)} history record(s) loaded from disk.")


if __name__ == "__main__":
    AtphorGUI().mainloop()
