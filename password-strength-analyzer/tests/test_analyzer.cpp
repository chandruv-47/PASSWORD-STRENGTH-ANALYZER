#include "PasswordAnalyzer.h"
#include <cassert>
#include <iostream>

void test_veryWeakPassword() {
    PasswordAnalyzer a;
    auto r = a.analyze("123");
    assert(r.level == StrengthLevel::VERY_WEAK);
    assert(r.score < 20);
    std::cout << "[PASS] Very weak password detected\n";
}

void test_commonPassword() {
    PasswordAnalyzer a;
    auto r = a.analyze("password");
    assert(r.score <= 10);
    std::cout << "[PASS] Common password penalised\n";
}

void test_strongPassword() {
    PasswordAnalyzer a;
    auto r = a.analyze("Tr0ub4dor&3xYz!9");
    assert(r.level == StrengthLevel::STRONG || r.level == StrengthLevel::VERY_STRONG);
    std::cout << "[PASS] Strong password recognised\n";
}

void test_characterClasses() {
    PasswordAnalyzer a;
    auto r = a.analyze("Hello1!");
    assert(r.hasUpper);
    assert(r.hasLower);
    assert(r.hasDigit);
    assert(r.hasSpecial);
    std::cout << "[PASS] Character classes detected correctly\n";
}

void test_reuse() {
    PasswordAnalyzer a;
    a.addToHistory("OldPass@99");
    assert(a.isReused("OldPass@99"));
    assert(!a.isReused("NewPass@99"));
    std::cout << "[PASS] Reuse detection works\n";
}

void test_suggestion() {
    PasswordAnalyzer a;
    std::string s = a.suggestStronger();
    assert(s.size() >= 16);
    auto r = a.analyze(s);
    assert(r.score >= 60);
    std::cout << "[PASS] Suggested password is strong (" << s << ")\n";
}

void test_strengthBar() {
    std::string bar = PasswordAnalyzer::strengthBar(75, 10);
    assert(bar.find('#') != std::string::npos);
    std::cout << "[PASS] Strength bar renders: " << bar << "\n";
}

int main() {
    std::cout << "Running unit tests...\n\n";
    test_veryWeakPassword();
    test_commonPassword();
    test_strongPassword();
    test_characterClasses();
    test_reuse();
    test_suggestion();
    test_strengthBar();
    std::cout << "\nAll tests passed!\n";
    return 0;
}
