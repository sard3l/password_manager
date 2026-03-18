"""
Модуль хранилища — storage.py
================================
Управляет зашифрованным JSON-файлом хранилища паролей.

Структура файла vault.json:
  {
    "salt": "<Base64-строка соли>",
    "entries": {
      "_verify": "<Base64 зашифрованного верификационного токена>",
      "github":  "<Base64 зашифрованной записи>",
      "gmail":   "<Base64 зашифрованной записи>",
      ...
    }
  }

Каждая запись хранится в зашифрованном виде.
Все данные шифруются мастер-паролем через CryptoManager.
Ключ '_verify' используется для проверки правильности мастер-пароля
без необходимости расшифровывать все записи.
"""

import base64
import json
import os
from datetime import datetime
from typing import Optional, List

from cryptography.fernet import InvalidToken

from crypto import CryptoManager


# Имя файла хранилища по умолчанию
DEFAULT_VAULT_FILE = "vault.json"

# Служебный ключ для верификации мастер-пароля
VERIFY_KEY = "_verify"
VERIFY_PLAINTEXT = "__securevault_ok__"


class VaultEntry:
    """
    Одна запись в хранилище.
    Содержит имя, пароль и необязательные поля: логин, URL, заметки.
    """

    def __init__(
        self,
        name: str,
        password: str,
        username: str = "",
        url: str = "",
        notes: str = "",
        created_at: str = None,
        updated_at: str = None,
    ):
        self.name = name
        self.password = password
        self.username = username
        self.url = url
        self.notes = notes
        now = datetime.now().isoformat(timespec="seconds")
        self.created_at = created_at or now
        self.updated_at = updated_at or now

    def to_dict(self) -> dict:
        """Сериализуем запись в словарь для хранения"""
        return {
            "name":       self.name,
            "password":   self.password,
            "username":   self.username,
            "url":        self.url,
            "notes":      self.notes,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
        }

    @classmethod
    def from_dict(cls, data: dict) -> "VaultEntry":
        """Создаём запись из словаря"""
        return cls(
            name=data["name"],
            password=data["password"],
            username=data.get("username", ""),
            url=data.get("url", ""),
            notes=data.get("notes", ""),
            created_at=data.get("created_at"),
            updated_at=data.get("updated_at"),
        )

    def update_timestamp(self) -> None:
        """Обновляем время изменения при редактировании"""
        self.updated_at = datetime.now().isoformat(timespec="seconds")


class VaultStorage:
    """
    Менеджер зашифрованного хранилища паролей.

    Пример использования:
        vault = VaultStorage()
        vault.create_vault("мой_мастер_пароль")

        vault.unlock("мой_мастер_пароль")
        vault.add_entry(VaultEntry("github", "super_secret_pass", username="user@mail.ru"))
        entry = vault.get_entry("github")
    """

    def __init__(self, vault_file: str = DEFAULT_VAULT_FILE):
        self.vault_file = vault_file
        self._crypto: Optional[CryptoManager] = None
        self._master: Optional[str] = None  # Мастер-пароль в памяти (только до закрытия)

    # ── Создание и разблокировка ───────────────────────────────────────────────

    def vault_exists(self) -> bool:
        """Проверяем, существует ли файл хранилища"""
        return os.path.exists(self.vault_file)

    def create_vault(self, master_password: str) -> None:
        """
        Создаём новое пустое хранилище.

        Генерируем уникальную соль, создаём верификационный токен
        и записываем в vault.json.
        """
        self._crypto = CryptoManager()  # Генерируем новую соль
        self._master = master_password

        # Создаём верификационный токен для проверки правильности пароля
        verify_token = self._crypto.encrypt(VERIFY_PLAINTEXT, master_password)

        vault_data = {
            "salt": base64.b64encode(self._crypto.salt).decode("utf-8"),
            "entries": {
                VERIFY_KEY: base64.b64encode(verify_token).decode("utf-8")
            },
        }
        self._write_file(vault_data)

    def unlock(self, master_password: str) -> bool:
        """
        Разблокируем хранилище, проверяя мастер-пароль.

        Загружаем соль из файла, пробуем расшифровать верификационный токен.
        Возвращает True если пароль верный, False — если нет.

        Исключения:
            FileNotFoundError — хранилище не найдено
        """
        if not self.vault_exists():
            raise FileNotFoundError(
                f"Хранилище не найдено: {self.vault_file}\n"
                "Создайте его командой: python main.py init"
            )

        raw = self._read_file()

        # Загружаем соль из файла и инициализируем CryptoManager
        salt = base64.b64decode(raw["salt"])
        self._crypto = CryptoManager(salt=salt)

        # Проверяем пароль через верификационный токен
        if VERIFY_KEY in raw.get("entries", {}):
            try:
                token_bytes = base64.b64decode(raw["entries"][VERIFY_KEY])
                result = self._crypto.decrypt(token_bytes, master_password)
                if result == VERIFY_PLAINTEXT:
                    self._master = master_password
                    return True
                return False
            except InvalidToken:
                return False
        else:
            # Хранилище без верификационного токена (старый формат) — принимаем
            self._master = master_password
            return True

    def _require_unlocked(self) -> None:
        """Проверяем, что хранилище разблокировано"""
        if not self._crypto or not self._master:
            raise RuntimeError("Хранилище не разблокировано. Вызовите unlock() сначала.")

    # ── CRUD-операции с записями ───────────────────────────────────────────────

    def add_entry(self, entry: VaultEntry) -> None:
        """
        Добавляем или обновляем запись.
        Данные записи шифруются перед сохранением.
        """
        self._require_unlocked()
        raw = self._read_file()

        # Сериализуем запись в JSON и шифруем
        entry_json = json.dumps(entry.to_dict(), ensure_ascii=False)
        encrypted = self._crypto.encrypt(entry_json, self._master)
        raw["entries"][entry.name] = base64.b64encode(encrypted).decode("utf-8")

        self._write_file(raw)

    def get_entry(self, name: str) -> Optional[VaultEntry]:
        """
        Получаем и расшифровываем запись по имени.
        Возвращает VaultEntry или None если запись не найдена.
        """
        self._require_unlocked()
        raw = self._read_file()

        if name not in raw["entries"] or name == VERIFY_KEY:
            return None

        try:
            token = base64.b64decode(raw["entries"][name])
            decrypted_json = self._crypto.decrypt(token, self._master)
            return VaultEntry.from_dict(json.loads(decrypted_json))
        except (InvalidToken, json.JSONDecodeError, KeyError):
            return None

    def update_entry(self, entry: VaultEntry) -> bool:
        """
        Обновляем существующую запись.
        Возвращает False если запись не существует.
        """
        self._require_unlocked()
        if not self.entry_exists(entry.name):
            return False
        entry.update_timestamp()
        self.add_entry(entry)
        return True

    def delete_entry(self, name: str) -> bool:
        """
        Удаляем запись.
        Возвращает True если удаление прошло успешно.
        """
        self._require_unlocked()
        raw = self._read_file()

        if name not in raw["entries"] or name == VERIFY_KEY:
            return False

        del raw["entries"][name]
        self._write_file(raw)
        return True

    def entry_exists(self, name: str) -> bool:
        """Проверяем, существует ли запись с данным именем"""
        raw = self._read_file()
        return name in raw.get("entries", {}) and name != VERIFY_KEY

    def list_entries(self) -> List[str]:
        """Возвращаем список имён всех записей (без расшифровки)"""
        raw = self._read_file()
        # Исключаем служебные записи (начинаются с '_')
        return sorted(
            key for key in raw.get("entries", {})
            if not key.startswith("_")
        )

    def search_entries(self, query: str) -> List[str]:
        """Поиск записей по подстроке имени (регистронезависимый)"""
        query_lower = query.lower()
        return [name for name in self.list_entries() if query_lower in name.lower()]

    def entry_count(self) -> int:
        """Количество записей в хранилище"""
        return len(self.list_entries())

    # ── Работа с файлом ────────────────────────────────────────────────────────

    def _read_file(self) -> dict:
        """Читаем JSON-файл хранилища"""
        with open(self.vault_file, "r", encoding="utf-8") as f:
            return json.load(f)

    def _write_file(self, data: dict) -> None:
        """
        Атомарно записываем JSON-файл хранилища.
        Сначала пишем во временный файл, затем переименовываем,
        чтобы избежать повреждения при сбое во время записи.
        """
        tmp_file = self.vault_file + ".tmp"
        with open(tmp_file, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        # Атомарная замена
        os.replace(tmp_file, self.vault_file)
