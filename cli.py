"""
Интерфейс командной строки — cli.py
======================================
Реализует все команды SecureVault:

  init     — создать новое хранилище
  add      — добавить/обновить запись
  get      — получить запись (и скопировать в буфер)
  list     — вывести список записей
  delete   — удалить запись
  generate — сгенерировать пароль
  check    — проверить надёжность пароля
  search   — поиск по имени записи
"""

import argparse
import getpass
import sys

from colorama import Fore, Style, init

from generator import PasswordGenerator
from storage import VaultStorage, VaultEntry

# Инициализируем colorama для Windows-совместимости
init(autoreset=True)

BANNER = f"""
{Fore.CYAN}╔══════════════════════════════════════════════╗
║   🔐  SecureVault — Менеджер паролей  v1.0   ║
║       Шифрование: AES-256 (Fernet/PBKDF2)    ║
╚══════════════════════════════════════════════╝{Style.RESET_ALL}"""


class CLI:
    """Главный класс интерфейса командной строки"""

    def __init__(self, vault_file: str = "vault.json"):
        self.vault = VaultStorage(vault_file)

    def run(self) -> None:
        """Точка входа: парсим аргументы и вызываем нужную команду"""
        print(BANNER)

        parser = argparse.ArgumentParser(
            description="SecureVault — зашифрованный менеджер паролей",
            formatter_class=argparse.RawDescriptionHelpFormatter,
            epilog="""
Примеры использования:
  python main.py init
  python main.py add github --username user@mail.ru --url https://github.com
  python main.py add work-vpn --generate --length 24
  python main.py get github --show
  python main.py get github --copy
  python main.py list
  python main.py delete github
  python main.py generate --length 20 --count 5
  python main.py generate --passphrase --words 5
  python main.py check "myP@ssw0rd"
  python main.py search git
            """,
        )

        subparsers = parser.add_subparsers(dest="command", metavar="команда")

        # ── init ──────────────────────────────────────────────────────────────
        subparsers.add_parser(
            "init",
            help="Создать новое зашифрованное хранилище"
        )

        # ── add ───────────────────────────────────────────────────────────────
        add_p = subparsers.add_parser("add", help="Добавить или обновить запись")
        add_p.add_argument("name",       help="Название записи (например: github, gmail, work-vpn)")
        add_p.add_argument("--username", "-u", default="", help="Логин / email")
        add_p.add_argument("--url",      default="", help="Адрес сайта или сервиса")
        add_p.add_argument("--notes",    "-n", default="", help="Произвольные заметки")
        add_p.add_argument("--generate", "-g", action="store_true",
                           help="Автоматически сгенерировать пароль")
        add_p.add_argument("--length",   "-l", type=int, default=16,
                           help="Длина генерируемого пароля (по умолчанию: 16)")

        # ── get ───────────────────────────────────────────────────────────────
        get_p = subparsers.add_parser("get", help="Получить запись")
        get_p.add_argument("name", help="Название записи")
        get_p.add_argument("--show", "-s", action="store_true",
                           help="Показать пароль в открытом виде")
        get_p.add_argument("--copy", "-c", action="store_true",
                           help="Скопировать пароль в буфер обмена")

        # ── list ──────────────────────────────────────────────────────────────
        subparsers.add_parser("list", help="Показать все записи")

        # ── delete ────────────────────────────────────────────────────────────
        del_p = subparsers.add_parser("delete", help="Удалить запись")
        del_p.add_argument("name", help="Название записи")
        del_p.add_argument("--yes", "-y", action="store_true",
                           help="Не спрашивать подтверждения")

        # ── generate ──────────────────────────────────────────────────────────
        gen_p = subparsers.add_parser("generate", help="Сгенерировать пароль(и)")
        gen_p.add_argument("--length",     "-l", type=int, default=16,
                           help="Длина пароля (по умолчанию: 16)")
        gen_p.add_argument("--count",      "-n", type=int, default=1,
                           help="Сколько паролей сгенерировать")
        gen_p.add_argument("--no-symbols", action="store_true",
                           help="Без спецсимволов")
        gen_p.add_argument("--no-upper",   action="store_true",
                           help="Без заглавных букв")
        gen_p.add_argument("--no-digits",  action="store_true",
                           help="Без цифр")
        gen_p.add_argument("--no-ambiguous", action="store_true",
                           help="Без омоглифов (0, O, 1, l, I)")
        gen_p.add_argument("--passphrase", action="store_true",
                           help="Сгенерировать passphrase из слов")
        gen_p.add_argument("--words",      type=int, default=4,
                           help="Количество слов для passphrase (по умолчанию: 4)")
        gen_p.add_argument("--copy",       "-c", action="store_true",
                           help="Скопировать первый пароль в буфер обмена")

        # ── check ─────────────────────────────────────────────────────────────
        chk_p = subparsers.add_parser("check", help="Проверить надёжность пароля")
        chk_p.add_argument("password", help="Пароль для проверки")

        # ── search ────────────────────────────────────────────────────────────
        srch_p = subparsers.add_parser("search", help="Поиск записей по названию")
        srch_p.add_argument("query", help="Поисковый запрос (часть названия)")

        args = parser.parse_args()

        if not args.command:
            parser.print_help()
            sys.exit(0)

        # Диспетчер команд
        commands = {
            "init":     self.cmd_init,
            "add":      self.cmd_add,
            "get":      self.cmd_get,
            "list":     self.cmd_list,
            "delete":   self.cmd_delete,
            "generate": self.cmd_generate,
            "check":    self.cmd_check,
            "search":   self.cmd_search,
        }
        commands[args.command](args)

    # ── Вспомогательные методы ─────────────────────────────────────────────────

    def _unlock_vault(self) -> None:
        """
        Проверяем наличие хранилища, запрашиваем мастер-пароль и разблокируем.
        При ошибке — выводим сообщение и завершаем программу.
        """
        if not self.vault.vault_exists():
            print(f"{Fore.RED}[!] Хранилище не найдено.{Style.RESET_ALL}")
            print(f"    Создайте его командой: {Fore.CYAN}python main.py init{Style.RESET_ALL}")
            sys.exit(1)

        master = getpass.getpass("Мастер-пароль: ")

        try:
            if not self.vault.unlock(master):
                print(f"{Fore.RED}[!] Неверный мастер-пароль{Style.RESET_ALL}")
                sys.exit(1)
        except FileNotFoundError as e:
            print(f"{Fore.RED}[!] {e}{Style.RESET_ALL}")
            sys.exit(1)

    def _copy_to_clipboard(self, text: str) -> bool:
        """Пытаемся скопировать текст в буфер обмена. Возвращает True при успехе."""
        try:
            import pyperclip
            pyperclip.copy(text)
            return True
        except ImportError:
            print(f"  {Fore.YELLOW}[!] Установите pyperclip для копирования: pip install pyperclip{Style.RESET_ALL}")
            return False
        except Exception as e:
            print(f"  {Fore.YELLOW}[!] Не удалось скопировать: {e}{Style.RESET_ALL}")
            return False

    # ── Команды ────────────────────────────────────────────────────────────────

    def cmd_init(self, args) -> None:
        """Создание нового хранилища"""
        if self.vault.vault_exists():
            answer = input(
                f"{Fore.YELLOW}[!] Хранилище уже существует. Перезаписать? "
                f"Все пароли будут потеряны! (да/нет): {Style.RESET_ALL}"
            ).strip().lower()
            if answer not in ("да", "yes", "y", "д"):
                print("Отменено.")
                return

        print("\nСоздание нового зашифрованного хранилища...")
        master = getpass.getpass("Придумайте мастер-пароль: ")
        confirm = getpass.getpass("Подтвердите мастер-пароль:  ")

        if master != confirm:
            print(f"{Fore.RED}[!] Пароли не совпадают{Style.RESET_ALL}")
            sys.exit(1)

        # Проверяем надёжность мастер-пароля
        strength = PasswordGenerator.check_strength(master)
        level_color = self._strength_color(strength["level"])
        print(f"\n  Надёжность: {level_color}{strength['level']}{Style.RESET_ALL} "
              f"({strength['score']}/{strength['max_score']} баллов, "
              f"~{strength['entropy']} бит энтропии)")

        if strength["score"] < 4:
            print(f"  {Fore.YELLOW}Рекомендации:{Style.RESET_ALL}")
            for issue in strength["issues"]:
                print(f"    • {issue}")
            answer = input("\nПродолжить с этим паролем? (да/нет): ").strip().lower()
            if answer not in ("да", "yes", "y", "д"):
                print("Отменено.")
                return

        self.vault.create_vault(master)
        print(f"\n{Fore.GREEN}[✓] Хранилище создано: vault.json{Style.RESET_ALL}")
        print(f"  {Fore.YELLOW}⚠  Запомните мастер-пароль — восстановить его невозможно!{Style.RESET_ALL}")

    def cmd_add(self, args) -> None:
        """Добавление или обновление записи"""
        self._unlock_vault()

        is_update = self.vault.entry_exists(args.name)

        # Получаем или генерируем пароль
        if args.generate:
            password = PasswordGenerator.generate(length=args.length)
            print(f"  {Fore.CYAN}Сгенерированный пароль: {password}{Style.RESET_ALL}")
        else:
            password = getpass.getpass(f"Пароль для '{args.name}': ")
            if not password:
                print(f"{Fore.RED}[!] Пароль не может быть пустым{Style.RESET_ALL}")
                return

        # Интерактивный ввод дополнительных полей (если не переданы через флаги)
        username = args.username or input("Логин/email (Enter — пропустить): ").strip()
        url      = args.url      or input("URL        (Enter — пропустить): ").strip()
        notes    = args.notes    or input("Заметки    (Enter — пропустить): ").strip()

        entry = VaultEntry(
            name=args.name,
            password=password,
            username=username,
            url=url,
            notes=notes,
        )

        self.vault.add_entry(entry)
        action = "обновлена" if is_update else "добавлена"
        print(f"{Fore.GREEN}[✓] Запись '{args.name}' {action}{Style.RESET_ALL}")

    def cmd_get(self, args) -> None:
        """Получение и отображение записи"""
        self._unlock_vault()

        entry = self.vault.get_entry(args.name)

        if not entry:
            print(f"{Fore.RED}[!] Запись '{args.name}' не найдена{Style.RESET_ALL}")
            # Подсказываем похожие
            similar = self.vault.search_entries(args.name)
            if similar:
                print(f"  Похожие: {', '.join(similar)}")
            return

        # Отображаем запись
        print(f"\n{Fore.CYAN}  ─── {entry.name} ───{Style.RESET_ALL}")
        if entry.username:
            print(f"  Логин:    {entry.username}")
        if entry.url:
            print(f"  URL:      {entry.url}")

        # Пароль по умолчанию скрыт
        if args.show:
            print(f"  Пароль:   {Fore.GREEN}{entry.password}{Style.RESET_ALL}")
        else:
            masked = "•" * min(len(entry.password), 16)
            print(f"  Пароль:   {masked}  (--show чтобы показать)")

        if entry.notes:
            print(f"  Заметки:  {entry.notes}")

        print(f"  Изменено: {entry.updated_at[:10]}")

        # Копирование в буфер обмена
        if args.copy:
            if self._copy_to_clipboard(entry.password):
                print(f"\n  {Fore.GREEN}[✓] Пароль скопирован в буфер обмена{Style.RESET_ALL}")

    def cmd_list(self, args) -> None:
        """Список всех записей"""
        self._unlock_vault()

        entries = self.vault.list_entries()

        if not entries:
            print(f"  {Fore.YELLOW}Хранилище пустое. Добавьте запись: python main.py add <название>{Style.RESET_ALL}")
            return

        print(f"\n  Записей в хранилище: {Fore.CYAN}{len(entries)}{Style.RESET_ALL}\n")
        for i, name in enumerate(entries, 1):
            print(f"  {i:3}.  {name}")

    def cmd_delete(self, args) -> None:
        """Удаление записи"""
        self._unlock_vault()

        if not self.vault.entry_exists(args.name):
            print(f"{Fore.RED}[!] Запись '{args.name}' не найдена{Style.RESET_ALL}")
            return

        if not args.yes:
            answer = input(
                f"{Fore.YELLOW}Удалить запись '{args.name}'? (да/нет): {Style.RESET_ALL}"
            ).strip().lower()
            if answer not in ("да", "yes", "y", "д"):
                print("Отменено.")
                return

        self.vault.delete_entry(args.name)
        print(f"{Fore.GREEN}[✓] Запись '{args.name}' удалена{Style.RESET_ALL}")

    def cmd_generate(self, args) -> None:
        """Генерация паролей без сохранения"""
        passwords = []

        for i in range(args.count):
            if args.passphrase:
                pwd = PasswordGenerator.generate_passphrase(word_count=args.words)
            else:
                pwd = PasswordGenerator.generate(
                    length=args.length,
                    use_upper=not args.no_upper,
                    use_digits=not args.no_digits,
                    use_symbols=not args.no_symbols,
                    exclude_ambiguous=args.no_ambiguous,
                )
            passwords.append(pwd)

            strength = PasswordGenerator.check_strength(pwd)
            color = self._strength_color(strength["level"])
            print(f"  {Fore.CYAN}{pwd:<35}{Style.RESET_ALL}  "
                  f"[{color}{strength['level']}{Style.RESET_ALL}  "
                  f"~{strength['entropy']} бит]")

        if args.copy and passwords:
            if self._copy_to_clipboard(passwords[0]):
                print(f"\n  {Fore.GREEN}[✓] Первый пароль скопирован в буфер обмена{Style.RESET_ALL}")

    def cmd_check(self, args) -> None:
        """Проверка надёжности переданного пароля"""
        pwd = args.password
        strength = PasswordGenerator.check_strength(pwd)
        color = self._strength_color(strength["level"])

        print(f"\n  Пароль:   {'•' * len(pwd)}  ({len(pwd)} символов)")
        print(f"  Энтропия: ~{strength['entropy']} бит")
        print(f"  Балл:     {strength['score']}/{strength['max_score']}")
        print(f"  Уровень:  {color}{strength['level']}{Style.RESET_ALL}")

        # Визуальная шкала
        filled = int(20 * strength["score"] / strength["max_score"])
        bar = "█" * filled + "░" * (20 - filled)
        print(f"  [{color}{bar}{Style.RESET_ALL}]")

        if strength["issues"]:
            print(f"\n  {Fore.YELLOW}Рекомендации:{Style.RESET_ALL}")
            for issue in strength["issues"]:
                print(f"    • {issue}")
        else:
            print(f"\n  {Fore.GREEN}[✓] Пароль соответствует всем критериям надёжности{Style.RESET_ALL}")

    def cmd_search(self, args) -> None:
        """Поиск записей по части названия"""
        self._unlock_vault()

        results = self.vault.search_entries(args.query)

        if not results:
            print(f"  {Fore.YELLOW}Записей по запросу '{args.query}' не найдено{Style.RESET_ALL}")
        else:
            print(f"\n  Найдено: {len(results)}\n")
            for name in results:
                print(f"  •  {name}")

    @staticmethod
    def _strength_color(level: str) -> str:
        """Возвращаем ANSI-цвет для уровня надёжности"""
        return {
            "Очень надёжный": Fore.GREEN,
            "Надёжный":       Fore.GREEN,
            "Средний":        Fore.YELLOW,
            "Слабый":         Fore.RED,
        }.get(level, Fore.WHITE)
