# 🔐 Advanced Password Generator

A real-world Python project featuring cryptographically secure password generation,
strength analysis, passphrase support, history tracking, and a beautiful terminal UI.

## 📦 Install

```bash
pip install rich pyperclip     # rich = beautiful UI, pyperclip = auto clipboard copy
```
Both are optional — the tool works with plain Python stdlib too.

## 🚀 Usage

### Interactive Mode (recommended)
```bash
python password_generator.py
```

### CLI Mode
```bash
# Quick strong 16-char password
python password_generator.py --quick

# Custom length and count
python password_generator.py --length 20 --count 5

# Passphrase (memorable, still secure)
python password_generator.py --passphrase

# Generate a PIN
python password_generator.py --pin 6

# Analyze any password
python password_generator.py --analyze "MyP@ssw0rd123"

# View history
python password_generator.py --history

# No symbols or digits
python password_generator.py --no-symbols --no-digits --length 24
```

## ✨ Features

| Feature | Description |
|---------|-------------|
| 🔒 Cryptographic security | Uses Python's `secrets` module — NOT `random` |
| 💪 Strength analyzer | Score 0–100, entropy bits, crack time estimate |
| 🧠 Passphrase mode | Human-memorable (e.g. `Tiger-Ocean-Swift-4821`) |
| 🔢 PIN generator | Secure numeric PINs of any length |
| 📋 History tracking | Stores SHA-256 hash — never the actual password |
| 📎 Clipboard support | Auto-copies to clipboard via `pyperclip` |
| 🎨 Rich UI | Beautiful terminal dashboard with progress bars |
| 🔍 Analyze mode | Paste any password to check its strength |
| 🗂 Bulk generation | Generate 5, 10, 50 passwords at once |

## 🏗️ Architecture

```
password_generator.py
│
├── generate_password()     → Cryptographically secure, guaranteed char types
├── generate_passphrase()   → EFF-style wordlist passphrase
├── generate_pin()          → Secure numeric PIN
│
├── analyze_strength()      → Score, entropy, variety, pattern detection
├── estimate_crack_time()   → Brute-force time at 1B guesses/sec
│
├── save_to_history()       → Store SHA-256 hash (NEVER plaintext)
├── load_history()          → Read from password_history.json
│
└── interactive_menu()      → Full rich terminal UI
```

## 🔐 Security Notes

- Uses `secrets.choice()` — cryptographically random (CSPRNG), not `random`
- History file stores SHA-256 **hashes only** — your actual passwords are never saved
- Guarantees at least 1 character from each selected type (avoids weak generation)
- Detects 15+ common passwords and warns immediately

## 💡 Real-World Extensions

- Add HIBP (Have I Been Pwned) API check for breached passwords
- Build a GUI with `tkinter` or `PyQt`
- Add AES-encrypted local vault (`cryptography` library)
- Export as Chrome/Firefox CSV import format
- Build a Flask REST API for team use
