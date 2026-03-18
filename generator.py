"""
Модуль генерации паролей — generator.py
=========================================
Генерирует криптографически стойкие пароли с помощью модуля secrets.

Отличие secrets от random:
  - random использует псевдослучайный генератор (предсказуемый при знании seed)
  - secrets использует /dev/urandom или CryptGenRandom — системный CSPRNG

Доступные режимы:
  1. Обычный пароль (буквы, цифры, спецсимволы)
  2. Passphrase (несколько случайных слов через разделитель)
"""

import re
import secrets
import string
from typing import List


class PasswordGenerator:
    """Генератор криптографически стойких паролей"""

    # Наборы символов
    LOWERCASE = string.ascii_lowercase            # abcdefghijklmnopqrstuvwxyz
    UPPERCASE = string.ascii_uppercase            # ABCDEFGHIJKLMNOPQRSTUVWXYZ
    DIGITS    = string.digits                     # 0123456789
    SYMBOLS   = "!@#$%^&*()_+-=[]{}|;:,.<>?"     # Спецсимволы

    # Омоглифы — символы, визуально похожие друг на друга
    # Часто вызывают ошибки при ручном вводе (0 и O, 1 и l и I)
    AMBIGUOUS_CHARS = set("0O1lI")

    # Встроенный словарь для passphrase
    WORDLIST: List[str] = [
        "able", "acid", "aged", "also", "area", "army", "away", "baby", "back", "ball",
        "band", "bank", "base", "bath", "bear", "beat", "bell", "best", "bird", "blue",
        "boat", "body", "bold", "bomb", "bond", "bone", "book", "boot", "born", "bulk",
        "busy", "call", "calm", "card", "care", "cash", "cave", "cell", "chat", "chip",
        "city", "clay", "clip", "club", "clue", "code", "coil", "cold", "copy", "core",
        "corn", "cost", "crew", "crop", "cube", "cure", "dark", "data", "date", "dawn",
        "dead", "deal", "dear", "debt", "deep", "desk", "dial", "diet", "dirt", "dock",
        "dome", "door", "dose", "dram", "draw", "drop", "drum", "duck", "dusk", "duty",
        "each", "earn", "edge", "epic", "even", "exam", "exit", "face", "fact", "fail",
        "fair", "fall", "fame", "farm", "fast", "fate", "feed", "feel", "file", "fill",
        "film", "find", "fire", "fish", "fist", "flag", "flat", "flew", "flip", "flow",
        "foam", "fold", "folk", "fond", "font", "food", "fool", "ford", "fore", "form",
        "fort", "foul", "free", "from", "fuel", "full", "fund", "gain", "gate", "gave",
        "gaze", "gear", "gift", "give", "glad", "glow", "glue", "goal", "gold", "good",
        "grab", "gray", "grew", "grid", "grim", "grip", "grit", "grow", "gulf", "gust",
        "half", "hall", "hand", "hang", "hard", "harm", "hash", "hate", "have", "hawk",
        "head", "heal", "heap", "heat", "heel", "held", "helm", "help", "hide", "high",
        "hill", "hint", "hire", "hold", "hole", "home", "hook", "hope", "horn", "host",
        "hour", "hunt", "hype", "icon", "idea", "idle", "inch", "iron", "item", "join",
        "jump", "just", "keen", "keep", "kind", "king", "know", "lack", "lake", "land",
    ]

    @classmethod
    def generate(
        cls,
        length: int = 16,
        use_upper: bool = True,
        use_digits: bool = True,
        use_symbols: bool = True,
        exclude_ambiguous: bool = False,
        exclude_chars: str = "",
    ) -> str:
        """
        Генерируем случайный пароль.

        Параметры:
            length            — длина пароля (минимум 8)
            use_upper         — включить заглавные буквы
            use_digits        — включить цифры
            use_symbols       — включить спецсимволы
            exclude_ambiguous — исключить похожие символы (0, O, 1, l, I)
            exclude_chars     — дополнительные символы для исключения

        Алгоритм:
            1. Формируем набор символов по флагам
            2. Гарантируем по одному символу каждого типа (обязательные)
            3. Добиваем до нужной длины случайными символами
            4. Перемешиваем с помощью secrets.SystemRandom
        """
        if length < 8:
            raise ValueError("Минимальная длина пароля — 8 символов")

        charset = cls.LOWERCASE
        required: List[str] = [secrets.choice(cls.LOWERCASE)]

        if use_upper:
            charset += cls.UPPERCASE
            required.append(secrets.choice(cls.UPPERCASE))

        if use_digits:
            charset += cls.DIGITS
            required.append(secrets.choice(cls.DIGITS))

        if use_symbols:
            charset += cls.SYMBOLS
            required.append(secrets.choice(cls.SYMBOLS))

        # Убираем нежелательные символы из набора
        exclude_set = set(exclude_chars)
        if exclude_ambiguous:
            exclude_set |= cls.AMBIGUOUS_CHARS

        charset = "".join(c for c in charset if c not in exclude_set)
        if not charset:
            raise ValueError("Набор символов пустой — слишком много исключений")

        # Добиваем до нужной длины
        remaining = length - len(required)
        rest = [secrets.choice(charset) for _ in range(remaining)]
        password_chars = required + rest

        # Перемешиваем криптографически безопасным способом
        rng = secrets.SystemRandom()
        rng.shuffle(password_chars)

        return "".join(password_chars)

    @classmethod
    def generate_passphrase(
        cls,
        word_count: int = 4,
        separator: str = "-",
        capitalize: bool = True,
    ) -> str:
        """
        Генерируем passphrase в стиле Diceware.

        Passphrase из 4 случайных слов (~52 бита энтропии) на практике
        безопаснее, чем короткий сложный пароль, и намного легче запомнить.

        Параметры:
            word_count  — количество слов (рекомендуется >= 4)
            separator   — разделитель между словами
            capitalize  — первое слово с заглавной буквы

        Пример результата: "Jump-acid-glow-7421"
        """
        words = [secrets.choice(cls.WORDLIST) for _ in range(word_count)]

        if capitalize and words:
            words[0] = words[0].capitalize()

        # Добавляем случайное число для энтропии
        suffix = str(secrets.randbelow(9000) + 1000)  # 4-значное число
        words.append(suffix)

        return separator.join(words)

    @staticmethod
    def check_strength(password: str) -> dict:
        """
        Оцениваем надёжность пароля по нескольким критериям.

        Возвращает словарь:
            score     — итоговый балл (0–8)
            max_score — максимальный балл (8)
            level     — текстовая оценка: "Слабый", "Средний", "Надёжный", "Очень надёжный"
            issues    — список рекомендаций
            entropy   — приблизительная энтропия в битах
        """
        score = 0
        issues: List[str] = []

        # ── Критерий 1: Длина ─────────────────────────────────────────────────
        if len(password) >= 20:
            score += 3
        elif len(password) >= 14:
            score += 2
        elif len(password) >= 10:
            score += 1
        else:
            issues.append("Слишком короткий (рекомендуется 14+ символов)")

        # ── Критерий 2: Разнообразие символов ─────────────────────────────────
        has_lower  = bool(re.search(r"[a-z]", password))
        has_upper  = bool(re.search(r"[A-Z]", password))
        has_digit  = bool(re.search(r"\d", password))
        has_symbol = bool(re.search(r"[!@#$%^&*()\-_=+\[\]{}|;:,.<>?/\\]", password))

        if has_lower:
            score += 1
        else:
            issues.append("Нет строчных букв")

        if has_upper:
            score += 1
        else:
            issues.append("Нет заглавных букв")

        if has_digit:
            score += 1
        else:
            issues.append("Нет цифр")

        if has_symbol:
            score += 2
        else:
            issues.append("Нет спецсимволов — они сильно увеличивают стойкость")

        # ── Критерий 3: Уникальность символов ─────────────────────────────────
        unique_ratio = len(set(password)) / len(password) if password else 0
        if unique_ratio < 0.5:
            issues.append("Много повторяющихся символов")

        # ── Приблизительная энтропия ──────────────────────────────────────────
        charset_size = 0
        if has_lower:  charset_size += 26
        if has_upper:  charset_size += 26
        if has_digit:  charset_size += 10
        if has_symbol: charset_size += 32

        import math
        entropy = len(password) * math.log2(charset_size) if charset_size else 0

        # ── Итоговая оценка ───────────────────────────────────────────────────
        if score >= 7:
            level = "Очень надёжный"
        elif score >= 5:
            level = "Надёжный"
        elif score >= 3:
            level = "Средний"
        else:
            level = "Слабый"

        return {
            "score":     score,
            "max_score": 8,
            "level":     level,
            "issues":    issues,
            "length":    len(password),
            "entropy":   round(entropy, 1),
        }
