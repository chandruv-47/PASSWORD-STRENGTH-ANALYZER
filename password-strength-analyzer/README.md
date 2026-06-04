# 🔐 Password Strength Analyzer

A C++ command-line tool that evaluates password strength, detects weak/common passwords, suggests secure alternatives, and optionally tracks password reuse history.

---

## Features

| Feature | Description |
|---|---|
| **Strength scoring** | 0–100 score based on length, character variety, and entropy |
| **Character analysis** | Detects uppercase, lowercase, digits, special chars |
| **Common password check** | Flags passwords from a built-in blocklist |
| **Reuse detection** | Hashes and stores past passwords to warn on reuse |
| **Strong password generator** | Suggests a cryptographically random 16-char password |
| **Visual strength bar** | `[########----] 60/100` progress bar in terminal |
| **ANSI color output** | Green/yellow/red feedback at a glance |

---

## Build

```bash
# Clone
git clone https://github.com/<your-username>/password-strength-analyzer.git
cd password-strength-analyzer

# Configure & build
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build

# Run
./build/password_analyzer

# Run tests
cd build && ctest --output-on-failure
```

**Requirements:** CMake ≥ 3.14, C++17 compiler (GCC/Clang/MSVC)

---

## Project Structure

```
password-strength-analyzer/
├── include/
│   └── PasswordAnalyzer.h      # Public API
├── src/
│   ├── PasswordAnalyzer.cpp    # Core logic
│   └── main.cpp                # CLI interface
├── tests/
│   └── test_analyzer.cpp       # Unit tests
├── CMakeLists.txt
└── README.md
```

---

## Usage Example

```
Options:
  [1] Analyze a password
  [2] Suggest a strong password
  [3] Add password to history (reuse check)
  [4] Clear password history
  [5] Exit

Enter password: Hello123
── Analysis Result ──────────────────────────
  Length  : 8 characters
  Classes : [A-Z] [a-z] [0-9]
  Strength: Moderate
  Score   : [########------------] 40/100

  Issues:
    • Missing special characters

  Suggestions:
    → Add special characters (!@#$%^&*) for extra strength
─────────────────────────────────────────────
```

---

## Learning Objectives

This project demonstrates:
- Object-oriented C++ design (class encapsulation, enums)
- String processing and character classification
- Basic entropy calculation
- Hash-based password history tracking
- CMake build system and unit testing with `<cassert>`
