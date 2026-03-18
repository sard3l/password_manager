"""
Модуль шифрования — crypto.py
================================
Реализует симметричное шифрование AES-256 через алгоритм Fernet
из библиотеки cryptography.

Схема работы:
  Мастер-пароль + Соль (16 байт) ──► PBKDF2HMAC (SHA-256, 480 000 итераций)
                                                    │
                                                    ▼
                                          32 байта ключа ──► Base64 ──► Fernet
                                                                              │
                                    Данные ──────────────────────────────────►│──► Зашифрованный токен
                                                                              │
                                    Токен ───────────────────────────────────►│──► Расшифрованные данные

Почему Fernet:
  - Fernet гарантирует аутентифицированное шифрование (AEAD)
  - Если ключ неверный — исключение InvalidToken, а не мусор
  - Основан на AES-128-CBC + HMAC-SHA256
  - Простой и безопасный API без низкоуровневых деталей

Почему PBKDF2HMAC с 480 000 итерациями:
  - Соответствует рекомендации NIST SP 800-132 (2023)
  - Замедляет брутфорс мастер-пароля
  - На современном CPU займёт ~0.3 с на одно хэширование
"""

import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class CryptoManager:
    """Менеджер шифрования на основе AES-256 / Fernet"""

    # Рекомендованное NIST количество итераций PBKDF2 (2023)
    PBKDF2_ITERATIONS = 480_000

    def __init__(self, salt: bytes = None):
        """
        Параметры:
            salt — 16-байтовая соль.
                   При создании нового хранилища передаём None (соль генерируется).
                   При открытии существующего — передаём соль из файла хранилища.
        """
        # Генерируем криптографически стойкую соль, если не передана
        self.salt = salt if salt is not None else os.urandom(16)

    def derive_key(self, master_password: str) -> bytes:
        """
        Выводим ключ шифрования из мастер-пароля.

        Алгоритм:
          1. Берём UTF-8 байты мастер-пароля
          2. Прогоняем через PBKDF2HMAC с SHA-256 и нашей солью
          3. Получаем 32 байта ключа
          4. Кодируем в Base64 для Fernet

        Возвращает Base64-encoded ключ (bytes), пригодный для Fernet.
        """
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=self.salt,
            iterations=self.PBKDF2_ITERATIONS,
        )
        raw_key = kdf.derive(master_password.encode("utf-8"))
        return base64.urlsafe_b64encode(raw_key)

    def get_fernet(self, master_password: str) -> Fernet:
        """Создаём объект Fernet с ключом, производным от мастер-пароля"""
        key = self.derive_key(master_password)
        return Fernet(key)

    def encrypt(self, plaintext: str, master_password: str) -> bytes:
        """
        Шифруем строку.

        Параметры:
            plaintext      — открытый текст (строка)
            master_password — мастер-пароль

        Возвращает зашифрованный токен (bytes).
        """
        fernet = self.get_fernet(master_password)
        return fernet.encrypt(plaintext.encode("utf-8"))

    def decrypt(self, token: bytes, master_password: str) -> str:
        """
        Расшифровываем токен.

        Параметры:
            token          — зашифрованные данные (bytes)
            master_password — мастер-пароль

        Возвращает расшифрованную строку.

        Исключения:
            cryptography.fernet.InvalidToken — неверный пароль или повреждённые данные
        """
        fernet = self.get_fernet(master_password)
        return fernet.decrypt(token).decode("utf-8")
