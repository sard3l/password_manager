#!/usr/bin/env python3
"""
SecureVault — Менеджер паролей с шифрованием AES-256
======================================================
Автор:    [Ваше имя]
Версия:   1.0
Описание: Консольный менеджер паролей с надёжным шифрованием.
          Все данные хранятся локально в зашифрованном файле vault.json.

Быстрый старт:
  python main.py init                  # Создать хранилище
  python main.py add github            # Добавить запись
  python main.py get github --copy     # Получить и скопировать пароль
  python main.py list                  # Посмотреть все записи
"""

from cli import CLI

if __name__ == "__main__":
    CLI().run()
