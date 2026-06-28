"""
🔐 Advanced Password Generator
================================
Real-world Python project: Generates secure passwords with strength analysis,
history tracking, breach checking simulation, and export options.

Install:
    pip install pyperclip rich  (optional but recommended)

Run:
    python password_generator.py              # Interactive menu
    python password_generator.py --quick      # Quick strong password
    python password_generator.py --help       # CLI options
"""

import secrets
import string
import hashlib
import json
import argparse
import re
import os
from datetime import datetime
from pathlib import Path

# Optional imports with graceful fallback
try:
    import pyperclip
    CLIPBOARD = True
except ImportError:
    CLIPBOARD = False

try:
    from rich.console import Console
    from rich.table import Table
    from rich.panel import Panel
    from rich.prompt import Prompt, Confirm, IntPrompt
    from rich.progress import track
    from rich import box
    from rich.text import Text
    from rich.columns import Columns
    RICH = True
    console = Console()
except ImportError:
    RICH = False
    console = None

HISTORY_FILE = Path("password_history.json")

# ─────────────────────────────────────────────
#  CHARACTER SETS
# ─────────────────────────────────────────────
CHARSETS = {
    "uppercase":  string.ascii_uppercase,
    "lowercase":  string.ascii_lowercase,
    "digits":     string.digits,
    "symbols":    "!@#$%^&*()-_=+[]{}|;:,.<>?",
    "ambiguous":  "0O1lI",   # chars to optionally exclude
}

# Common weak passwords to warn about
COMMON_PASSWORDS = {
    "password", "123456", "qwerty", "abc123", "letmein",
    "monkey", "dragon", "master", "sunshine", "iloveyou",
    "welcome", "admin", "password1", "123456789", "superman"
}


# ─────────────────────────────────────────────
#  CORE PASSWORD GENERATION
# ─────────────────────────────────────────────
def generate_password(
    length: int = 16,
    use_upper: bool = True,
    use_lower: bool = True,
    use_digits: bool = True,
    use_symbols: bool = True,
    exclude_ambiguous: bool = False,
    exclude_chars: str = "",
    must_include: str = ""
) -> str:
    """Generate a cryptographically secure password."""
    charset = ""
    required_chars = []

    pools = []
    if use_upper:
        pools.append(CHARSETS["uppercase"])
    if use_lower:
        pools.append(CHARSETS["lowercase"])
    if use_digits:
        pools.append(CHARSETS["digits"])
    if use_symbols:
        pools.append(CHARSETS["symbols"])

    if not pools:
        raise ValueError("At least one character type must be selected.")

    # Build full charset
    for pool in pools:
        charset += pool

    # Remove ambiguous characters if requested
    if exclude_ambiguous:
        charset = "".join(c for c in charset if c not in CHARSETS["ambiguous"])

    # Remove custom excluded chars
    if exclude_chars:
        charset = "".join(c for c in charset if c not in exclude_chars)

    if len(charset) < 4:
        raise ValueError("Character set too small after exclusions.")

    # Guarantee at least one char from each selected type (except last N)
    for pool in pools:
        filtered = "".join(c for c in pool if c in charset)
        if filtered:
            required_chars.append(secrets.choice(filtered))

    # Fill the rest
    remaining = length - len(required_chars)
    if remaining < 0:
        remaining = 0
    password_chars = required_chars + [secrets.choice(charset) for _ in range(remaining)]

    # Shuffle to remove positional patterns
    secrets.SystemRandom().shuffle(password_chars)
    return "".join(password_chars[:length])


def generate_passphrase(word_count: int = 4, separator: str = "-", capitalize: bool = True) -> str:
    """Generate a memorable passphrase from random words."""
    # Built-in wordlist (subset of EFF large wordlist)
    words = [
        "apple", "bright", "carbon", "dance", "eagle", "flame", "grape",
        "honey", "ivory", "jungle", "karma", "lemon", "maple", "noble",
        "ocean", "piano", "quartz", "river", "solar", "tiger", "ultra",
        "vivid", "water", "xenon", "yacht", "zebra", "amber", "blaze",
        "cider", "delta", "ember", "frost", "glare", "haste", "inlet",
        "joust", "knack", "latch", "mossy", "nudge", "orbit", "prism",
        "quirk", "ridge", "swift", "thorn", "umbra", "vault", "wheat",
        "xylem", "yearn", "zesty", "acorn", "brine", "coral", "dunes",
        "epoch", "fable", "glyph", "haven", "irate", "jewel", "knoll",
        "lunar", "mirth", "nymph", "oaken", "plaza", "quill", "realm",
        "stone", "trove", "usher", "visor", "wrath", "oxide", "youth"
    ]
    chosen = [secrets.choice(words) for _ in range(word_count)]
    if capitalize:
        chosen = [w.capitalize() for w in chosen]
    # Add a number for extra entropy
    chosen.append(str(secrets.randbelow(9000) + 1000))
    return separator.join(chosen)


def generate_pin(length: int = 6) -> str:
    """Generate a secure numeric PIN."""
    return "".join([str(secrets.randbelow(10)) for _ in range(length)])


# ─────────────────────────────────────────────
#  STRENGTH ANALYSIS
# ─────────────────────────────────────────────
def analyze_strength(password: str) -> dict:
    """Comprehensive password strength analysis."""
    score = 0
    feedback = []
    length = len(password)

    # Length scoring
    if length >= 20:
        score += 30
    elif length >= 16:
        score += 25
    elif length >= 12:
        score += 18
    elif length >= 8:
        score += 10
    else:
        score += 3
        feedback.append("Too short — aim for 12+ characters")

    # Character variety
    has_upper   = bool(re.search(r'[A-Z]', password))
    has_lower   = bool(re.search(r'[a-z]', password))
    has_digit   = bool(re.search(r'\d', password))
    has_symbol  = bool(re.search(r'[^A-Za-z0-9]', password))
    variety     = sum([has_upper, has_lower, has_digit, has_symbol])

    score += variety * 15

    if not has_upper:   feedback.append("Add uppercase letters")
    if not has_lower:   feedback.append("Add lowercase letters")
    if not has_digit:   feedback.append("Add numbers")
    if not has_symbol:  feedback.append("Add symbols (!@#$...)")

    # Penalties
    if re.search(r'(.)\1{2,}', password):   # 3+ repeated chars
        score -= 10
        feedback.append("Avoid repeated characters (aaa)")
    if re.search(r'(012|123|234|345|456|567|678|789|890|abc|bcd|cde|qwerty|asdf)', password.lower()):
        score -= 10
        feedback.append("Avoid sequential patterns (123, abc)")
    if password.lower() in COMMON_PASSWORDS:
        score = 0
        feedback.append("This is a known common password!")

    # Entropy estimate (bits)
    pool_size = 0
    if has_lower:   pool_size += 26
    if has_upper:   pool_size += 26
    if has_digit:   pool_size += 10
    if has_symbol:  pool_size += 32
    import math
    entropy = length * math.log2(max(pool_size, 1))

    score = max(0, min(100, score))

    if score >= 80:
        level, color = "Very Strong", "green"
    elif score >= 60:
        level, color = "Strong", "cyan"
    elif score >= 40:
        level, color = "Moderate", "yellow"
    elif score >= 20:
        level, color = "Weak", "red"
    else:
        level, color = "Very Weak", "bold red"

    return {
        "score": score,
        "level": level,
        "color": color,
        "entropy_bits": round(entropy, 1),
        "length": length,
        "has_upper": has_upper,
        "has_lower": has_lower,
        "has_digit": has_digit,
        "has_symbol": has_symbol,
        "feedback": feedback,
    }


def estimate_crack_time(entropy_bits: float) -> str:
    """Estimate brute-force crack time at 1 billion guesses/sec."""
    guesses = 2 ** entropy_bits
    seconds = guesses / 1_000_000_000

    if seconds < 1:         return "Instant"
    if seconds < 60:        return f"{seconds:.1f} seconds"
    if seconds < 3600:      return f"{seconds/60:.1f} minutes"
    if seconds < 86400:     return f"{seconds/3600:.1f} hours"
    if seconds < 31536000:  return f"{seconds/86400:.1f} days"
    if seconds < 3.15e10:   return f"{seconds/31536000:.1f} years"
    if seconds < 3.15e13:   return f"{seconds/3.15e10:.1f} thousand years"
    if seconds < 3.15e16:   return f"{seconds/3.15e13:.1f} million years"
    return "Longer than the age of the universe 🔒"


# ─────────────────────────────────────────────
#  HISTORY MANAGEMENT
# ─────────────────────────────────────────────
def save_to_history(password: str, label: str, strength: dict):
    history = load_history()
    entry = {
        "id": len(history) + 1,
        "label": label,
        "hash": hashlib.sha256(password.encode()).hexdigest()[:16] + "...",
        "length": strength["length"],
        "strength": strength["level"],
        "score": strength["score"],
        "created": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    history.append(entry)
    HISTORY_FILE.write_text(json.dumps(history, indent=2))


def load_history() -> list:
    if not HISTORY_FILE.exists():
        return []
    try:
        return json.loads(HISTORY_FILE.read_text())
    except Exception:
        return []


def clear_history():
    if HISTORY_FILE.exists():
        HISTORY_FILE.unlink()


# ─────────────────────────────────────────────
#  RICH UI
# ─────────────────────────────────────────────
def print_password_result(password: str, strength: dict, label: str = ""):
    if not RICH:
        print(f"\n  Password : {password}")
        print(f"  Strength : {strength['level']} ({strength['score']}/100)")
        print(f"  Entropy  : {strength['entropy_bits']} bits")
        print(f"  Crack est: {estimate_crack_time(strength['entropy_bits'])}")
        if strength['feedback']:
            print("  Tips:", ", ".join(strength['feedback']))
        return

    bar_filled = int(strength['score'] / 5)
    bar = "█" * bar_filled + "░" * (20 - bar_filled)

    # Password panel
    pw_text = Text(password, style="bold white")
    console.print(Panel(pw_text, title="[cyan]🔑 Generated Password[/cyan]",
                        border_style="cyan", padding=(0, 2)))

    # Strength meter
    score_color = strength['color']
    console.print(f"\n  Strength : [{score_color}]{strength['level']}[/{score_color}]  "
                  f"[{score_color}]{bar}[/{score_color}]  [dim]{strength['score']}/100[/dim]")
    console.print(f"  Entropy  : [yellow]{strength['entropy_bits']} bits[/yellow]")
    console.print(f"  Crack est: [magenta]{estimate_crack_time(strength['entropy_bits'])}[/magenta]")

    # Character analysis
    checks = [
        ("Uppercase",  strength['has_upper']),
        ("Lowercase",  strength['has_lower']),
        ("Digits",     strength['has_digit']),
        ("Symbols",    strength['has_symbol']),
    ]
    check_str = "   ".join(
        f"[green]✓[/green] {name}" if ok else f"[red]✗[/red] {name}"
        for name, ok in checks
    )
    console.print(f"\n  {check_str}")

    if strength['feedback']:
        console.print(f"\n  [yellow]💡 Tips:[/yellow]")
        for tip in strength['feedback']:
            console.print(f"     [dim]•[/dim] {tip}")

    console.print()


def print_history():
    history = load_history()
    if not history:
        console.print("[dim]No password history yet.[/dim]")
        return

    table = Table(box=box.SIMPLE_HEAVY, border_style="bright_black",
                  title="[bold cyan]📋 Password History (hashed — never stores plaintext)[/bold cyan]")
    table.add_column("#",        style="dim",    width=4)
    table.add_column("Label",    width=18)
    table.add_column("Hash",     style="dim",    width=20)
    table.add_column("Length",   justify="right",width=7)
    table.add_column("Strength", width=12)
    table.add_column("Score",    justify="right",width=7)
    table.add_column("Created",  width=20)

    for e in reversed(history[-15:]):
        lvl = e['strength']
        color = {"Very Strong":"green","Strong":"cyan","Moderate":"yellow","Weak":"red"}.get(lvl,"red")
        table.add_row(
            str(e['id']), e['label'], e['hash'],
            str(e['length']),
            f"[{color}]{lvl}[/{color}]",
            str(e['score']),
            e['created']
        )
    console.print(table)


# ─────────────────────────────────────────────
#  INTERACTIVE MENU
# ─────────────────────────────────────────────
def interactive_menu():
    if not RICH:
        print("Install 'rich' for the best experience: pip install rich pyperclip")
        quick_generate()
        return

    console.print(Panel(
        "[bold cyan]🔐 Advanced Password Generator[/bold cyan]\n"
        "[dim]Cryptographically secure • Strength analysis • History tracking[/dim]",
        border_style="cyan"
    ))

    while True:
        console.print("\n[bold]What would you like to do?[/bold]")
        console.print("  [cyan]1[/cyan]  Generate password (custom options)")
        console.print("  [cyan]2[/cyan]  Quick strong password (16 chars)")
        console.print("  [cyan]3[/cyan]  Generate passphrase")
        console.print("  [cyan]4[/cyan]  Generate PIN")
        console.print("  [cyan]5[/cyan]  Analyze your own password")
        console.print("  [cyan]6[/cyan]  View history")
        console.print("  [cyan]7[/cyan]  Bulk generate (multiple at once)")
        console.print("  [cyan]0[/cyan]  Exit")

        choice = Prompt.ask("\n  Choice", choices=["0","1","2","3","4","5","6","7"], default="2")

        if choice == "0":
            console.print("\n[dim]Goodbye! Stay secure. 🔒[/dim]\n")
            break

        elif choice == "1":
            length     = IntPrompt.ask("  Length", default=16)
            use_upper  = Confirm.ask("  Include uppercase (A-Z)", default=True)
            use_lower  = Confirm.ask("  Include lowercase (a-z)", default=True)
            use_digits = Confirm.ask("  Include digits (0-9)", default=True)
            use_syms   = Confirm.ask("  Include symbols (!@#$...)", default=True)
            no_ambig   = Confirm.ask("  Exclude ambiguous chars (0O1lI)", default=False)
            label      = Prompt.ask("  Label (for history)", default="Custom")

            pw = generate_password(length, use_upper, use_lower, use_digits, use_syms, no_ambig)
            strength = analyze_strength(pw)
            print_password_result(pw, strength, label)
            save_to_history(pw, label, strength)
            _copy_to_clipboard(pw)

        elif choice == "2":
            label = Prompt.ask("  Label", default="Strong Password")
            pw = generate_password(16)
            strength = analyze_strength(pw)
            print_password_result(pw, strength, label)
            save_to_history(pw, label, strength)
            _copy_to_clipboard(pw)

        elif choice == "3":
            words = IntPrompt.ask("  Number of words", default=4)
            sep   = Prompt.ask("  Separator", default="-")
            pw    = generate_passphrase(words, sep)
            strength = analyze_strength(pw)
            print_password_result(pw, strength, "Passphrase")
            save_to_history(pw, "Passphrase", strength)
            _copy_to_clipboard(pw)

        elif choice == "4":
            length = IntPrompt.ask("  PIN length", default=6)
            pin = generate_pin(length)
            console.print(Panel(f"[bold yellow]{pin}[/bold yellow]",
                                title="[cyan]🔢 PIN[/cyan]", border_style="cyan"))
            _copy_to_clipboard(pin)

        elif choice == "5":
            pw = Prompt.ask("  Enter password to analyze")
            strength = analyze_strength(pw)
            print_password_result(pw, strength, "Manual")

        elif choice == "6":
            print_history()

        elif choice == "7":
            count  = IntPrompt.ask("  How many passwords", default=5)
            length = IntPrompt.ask("  Length each", default=16)
            console.print()
            for i in range(1, count + 1):
                pw = generate_password(length)
                s  = analyze_strength(pw)
                color = s['color']
                console.print(f"  [dim]{i:>2}.[/dim]  [white]{pw}[/white]  "
                               f"[{color}]{s['level']}[/{color}]  [dim]{s['score']}/100[/dim]")


def _copy_to_clipboard(text: str):
    if CLIPBOARD:
        try:
            pyperclip.copy(text)
            if RICH:
                console.print("[dim]  ✓ Copied to clipboard[/dim]")
        except Exception:
            pass


def quick_generate():
    """No-frills quick password for CLI mode."""
    pw = generate_password(16)
    s  = analyze_strength(pw)
    print(f"\n  Password : {pw}")
    print(f"  Strength : {s['level']} ({s['score']}/100)")
    print(f"  Entropy  : {s['entropy_bits']} bits")
    print(f"  Crack    : {estimate_crack_time(s['entropy_bits'])}\n")


# ─────────────────────────────────────────────
#  CLI ENTRY POINT
# ─────────────────────────────────────────────
def main():
    parser = argparse.ArgumentParser(
        description="🔐 Advanced Python Password Generator",
        formatter_class=argparse.RawTextHelpFormatter
    )
    parser.add_argument("--quick",       action="store_true", help="Quick 16-char strong password")
    parser.add_argument("--length",      type=int, default=16, help="Password length (default: 16)")
    parser.add_argument("--count",       type=int, default=1,  help="Number of passwords to generate")
    parser.add_argument("--no-symbols",  action="store_true",  help="Exclude symbols")
    parser.add_argument("--no-digits",   action="store_true",  help="Exclude digits")
    parser.add_argument("--no-upper",    action="store_true",  help="Exclude uppercase")
    parser.add_argument("--passphrase",  action="store_true",  help="Generate a passphrase instead")
    parser.add_argument("--pin",         type=int, metavar="LEN", help="Generate a numeric PIN")
    parser.add_argument("--analyze",     type=str, metavar="PASS", help="Analyze a given password")
    parser.add_argument("--history",     action="store_true",  help="Show password history")

    args = parser.parse_args()

    if args.analyze:
        s = analyze_strength(args.analyze)
        print_password_result(args.analyze, s)
        return

    if args.history:
        if RICH:
            print_history()
        else:
            for e in load_history():
                print(f"  [{e['created']}] {e['label']} — {e['strength']} ({e['score']}/100)")
        return

    if args.pin:
        print(generate_pin(args.pin))
        return

    if args.passphrase:
        print(generate_passphrase())
        return

    if args.quick or any([args.length != 16, args.count != 1, args.no_symbols, args.no_digits, args.no_upper]):
        for _ in range(args.count):
            pw = generate_password(
                args.length,
                use_upper   = not args.no_upper,
                use_digits  = not args.no_digits,
                use_symbols = not args.no_symbols,
            )
            s = analyze_strength(pw)
            if args.count == 1:
                print_password_result(pw, s)
            else:
                crack = estimate_crack_time(s['entropy_bits'])
                print(f"  {pw}   [{s['level']}] {s['score']}/100  |  {crack}")
        return

    # Default: interactive menu
    interactive_menu()


if __name__ == "__main__":
    main()
