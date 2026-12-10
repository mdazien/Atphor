"""
history_store.py
----------------
Persistent encrypted-message history stored atomically in `./atphor_vault/history.json`.
Preserves timestamps, actions, and encrypted tokens across restarts and OS reboots
without ever writing secret keys or plaintexts to disk.
"""

import json
import os
from datetime import datetime
from pathlib import Path


class HistoryStore:
    def __init__(self, folder: str | Path = "./atphor_vault") -> None:
        self.folder = Path(folder)
        self.file = self.folder / "history.json"
        self.items: list[dict] = []
        self.load()

    def load(self) -> None:
        self.folder.mkdir(parents=True, exist_ok=True)
        if self.file.is_file():
            try:
                data = json.loads(self.file.read_text(encoding="utf-8"))
                self.items = data if isinstance(data, list) else []
            except Exception:
                self.items = []
        else:
            self.items = []
            self._save()

    def _save(self) -> None:
        temp = self.file.with_name("history.tmp")
        temp.write_text(json.dumps(self.items, indent=2), encoding="utf-8")
        os.replace(temp, self.file)

    def add(self, action: str, status: str, token: str = "") -> None:
        self.items.append({
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "action": action,
            "status": status,
            "token": token,
        })
        self._save()

    def clear(self) -> None:
        self.items = []
        self._save()

    def recent(self, limit: int = 50) -> list[dict]:
        return list(reversed(self.items[-limit:]))
