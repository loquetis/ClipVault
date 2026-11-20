"""Decides whether copied text looks like a secret (password, token, key, card number). Used to skip it, never to store it.
It is a heuristic: it errs towards skipping short random-looking single words, and towards keeping normal prose, code,
URLs, paths and e-mail addresses."""
import math
import re

PEM_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*(PRIVATE KEY|ENCRYPTED|SECRET)[A-Z0-9 ]*-----")
TOKEN_RE = re.compile(r"""(?x)^(
    sk-[A-Za-z0-9_\-]{16,} | sk_(live|test)_[A-Za-z0-9]{16,} | pk_live_[A-Za-z0-9]{16,} | rk_live_[A-Za-z0-9]{16,} |
    gh[pousr]_[A-Za-z0-9]{30,} | github_pat_[A-Za-z0-9_]{40,} | glpat-[A-Za-z0-9_\-]{16,} |
    xox[baprs]-[A-Za-z0-9\-]{10,} | AKIA[0-9A-Z]{16} | ASIA[0-9A-Z]{16} | AIza[0-9A-Za-z_\-]{35} |
    npm_[A-Za-z0-9]{30,} | SG\.[A-Za-z0-9_\-]{16,}\.[A-Za-z0-9_\-]{16,} | hf_[A-Za-z0-9]{30,} |
    eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,} | (Bearer|Basic)\s+[A-Za-z0-9._~+/=\-]{16,}
    )$""")
KV_RE = re.compile(r"(?i)\b(pass(word|wd|phrase)?|pwd|secret|api[_\- ]?key|access[_\- ]?key|auth[_\- ]?token|token|private[_\- ]?key)\b\s*[:=]\s*[\"']?[^\s\"']{6,}")
CARD_RE = re.compile(r"^(?:\d[ \-]?){13,19}$")
UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
HEXHASH_RE = re.compile(r"^[0-9a-fA-F]{32,128}$")


def luhn_ok(digits):
    total, alt = 0, False
    for ch in reversed(digits):
        d = ord(ch) - 48
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def entropy(s):
    if not s:
        return 0.0
    counts = {}
    for c in s:
        counts[c] = counts.get(c, 0) + 1
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in counts.values())


def classes(s):
    return sum([any(c.islower() for c in s), any(c.isupper() for c in s), any(c.isdigit() for c in s), any((not c.isalnum()) and not c.isspace() for c in s)])


def reason(text):
    """None if the text looks fine to keep, else a short reason (never contains the text)."""
    if not text:
        return None
    t = text.strip()
    if len(t) > 20000:
        return "private key" if PEM_RE.search(t[:20000]) else None
    if PEM_RE.search(t):
        return "private key"
    one_line = "\n" not in t and "\r" not in t
    if one_line and len(t) <= 400:
        if TOKEN_RE.match(t):
            return "access token"
        if CARD_RE.match(t):
            digits = re.sub(r"\D", "", t)
            if 13 <= len(digits) <= 19 and luhn_ok(digits) and len(set(digits)) > 1:
                return "card number"
    if len(t) <= 400 and KV_RE.search(t):
        return "password or key assignment"
    if one_line and " " not in t and "\t" not in t and 8 <= len(t) <= 128:
        if "://" in t or t.startswith(("\\\\", "/", "~")) or re.match(r"^[A-Za-z]:[\\/]", t) or UUID_RE.match(t) or HEXHASH_RE.match(t):
            return None
        if "@" in t and re.match(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$", t):
            return None                                   # e-mail address
        if re.match(r"^[vV]?\d+(\.\d+)+([\-+.][A-Za-z0-9.]+)*$", t):
            return None                                   # version numbers
        if re.match(r"^[A-Za-z]+(\.[A-Za-z0-9_\-]+)+$", t) or re.match(r"^[\w\-]+\.[A-Za-z]{2,5}$", t):
            return None                                   # dotted names / file names / domains
        if re.match(r"^[A-Za-z][a-z]*(?:[A-Z][a-z0-9]*)+$", t) and not re.search(r"\d.*\d", t):
            return None                                   # camelCase / PascalCase identifier
        if re.match(r"^[a-z0-9]+([_\-][a-z0-9]+)+$", t) and not re.search(r"\d{3}", t):
            return None                                   # snake_case / kebab-case word list
        cl, ent = classes(t), entropy(t)
        if cl >= 3 and ent >= 2.8:
            return "looks like a password"
        if len(t) >= 20 and cl >= 2 and ent >= 4.0 and re.match(r"^[A-Za-z0-9+/_=\-]+$", t):
            return "looks like a secret token"
    return None
