#include "PasswordAnalyzer.h"
#include <iostream>
#include <string>
#include <limits>

// ANSI colour helpers
namespace Color {
    const std::string RESET   = "\033[0m";
    const std::string RED     = "\033[31m";
    const std::string YELLOW  = "\033[33m";
    const std::string GREEN   = "\033[32m";
    const std::string CYAN    = "\033[36m";
    const std::string BOLD    = "\033[1m";
    const std::string MAGENTA = "\033[35m";
}

std::string colorForScore(int score) {
    if (score >= 80) return Color::GREEN;
    if (score >= 60) return Color::CYAN;
    if (score >= 40) return Color::YELLOW;
    return Color::RED;
}

void printResult(const AnalysisResult& r, const PasswordAnalyzer& analyzer) {
    std::cout << "\n" << Color::BOLD << "── Analysis Result ──────────────────────────" << Color::RESET << "\n";
    std::cout << "  Length  : " << r.length << " characters\n";
    std::cout << "  Classes : "
              << (r.hasUpper   ? "[A-Z] " : "")
              << (r.hasLower   ? "[a-z] " : "")
              << (r.hasDigit   ? "[0-9] " : "")
              << (r.hasSpecial ? "[!@#] " : "")
              << "\n";

    std::string col = colorForScore(r.score);
    std::cout << "  Strength: " << col << Color::BOLD << r.label << Color::RESET << "\n";
    std::cout << "  Score   : " << col
              << PasswordAnalyzer::strengthBar(r.score)
              << Color::RESET << "\n";

    if (!r.issues.empty()) {
        std::cout << "\n" << Color::RED << "  Issues:\n" << Color::RESET;
        for (const auto& i : r.issues)
            std::cout << "    • " << i << "\n";
    }
    if (!r.suggestions.empty()) {
        std::cout << "\n" << Color::YELLOW << "  Suggestions:\n" << Color::RESET;
        for (const auto& s : r.suggestions)
            std::cout << "    → " << s << "\n";
    }
    std::cout << Color::BOLD << "─────────────────────────────────────────────\n" << Color::RESET;
}

void printBanner() {
    std::cout << Color::BOLD << Color::CYAN
              << R"(
 ____                                     _
|  _ \ __ _ ___ _____      _____  _ __ __| |
| |_) / _` / __/ __\ \ /\ / / _ \| '__/ _` |
|  __/ (_| \__ \__ \\ V  V / (_) | | | (_| |
|_|   \__,_|___/___/ \_/\_/ \___/|_|  \__,_|
  ____  _                        _   _
 / ___|| |_ _ __ ___ _ __   __ _| |_| |__
 \___ \| __| '__/ _ \ '_ \ / _` | __| '_ \
  ___) | |_| | |  __/ | | | (_| | |_| | | |
 |____/ \__|_|  \___|_| |_|\__, |\__|_| |_|
    _                _       _|___/
   / \   _ __   __ _| |_   _ _____ _ __
  / _ \ | '_ \ / _` | | | | |_  / _ \ '__|
 / ___ \| | | | (_| | | |_| |/ /  __/ |
/_/   \_\_| |_|\__,_|_|\__, /___\___|_|
                        |___/
)" << Color::RESET << "\n";
}

int main() {
    printBanner();
    std::cout << "  Evaluate password strength, get suggestions, and check reuse.\n\n";

    PasswordAnalyzer analyzer;
    std::string input;

    while (true) {
        std::cout << Color::BOLD << "Options:\n" << Color::RESET
                  << "  [1] Analyze a password\n"
                  << "  [2] Suggest a strong password\n"
                  << "  [3] Add password to history (reuse check)\n"
                  << "  [4] Clear password history\n"
                  << "  [5] Exit\n"
                  << "\nChoice: ";

        int choice;
        std::cin >> choice;
        std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');

        switch (choice) {
            case 1: {
                std::cout << "Enter password: ";
                std::getline(std::cin, input);
                if (input.empty()) { std::cout << "No input.\n"; break; }
                AnalysisResult result = analyzer.analyze(input);
                printResult(result, analyzer);
                break;
            }
            case 2: {
                std::string suggestion = analyzer.suggestStronger();
                std::cout << "\n" << Color::GREEN << "  Suggested password: "
                          << Color::BOLD << suggestion << Color::RESET << "\n";
                std::cout << "  (Copy it to a password manager!)\n\n";
                AnalysisResult r = analyzer.analyze(suggestion);
                std::cout << "  Score: " << Color::GREEN
                          << PasswordAnalyzer::strengthBar(r.score)
                          << Color::RESET << "\n\n";
                break;
            }
            case 3: {
                std::cout << "Enter password to save to history: ";
                std::getline(std::cin, input);
                analyzer.addToHistory(input);
                std::cout << Color::YELLOW << "  Saved (hashed). Future reuse will be flagged.\n\n" << Color::RESET;
                break;
            }
            case 4: {
                analyzer.clearHistory();
                std::cout << Color::YELLOW << "  History cleared.\n\n" << Color::RESET;
                break;
            }
            case 5:
                std::cout << "\nStay secure! Goodbye.\n\n";
                return 0;
            default:
                std::cout << "Invalid choice. Try again.\n\n";
        }
    }
}
