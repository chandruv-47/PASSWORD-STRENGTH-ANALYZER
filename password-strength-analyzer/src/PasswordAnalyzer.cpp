#include "PasswordAnalyzer.h"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <random>
#include <sstream>
#include <functional>

// ── constructor ──────────────────────────────────────────────────────────────
PasswordAnalyzer::PasswordAnalyzer() {
    loadCommonPasswords();
}

// ── core analysis ────────────────────────────────────────────────────────────
AnalysisResult PasswordAnalyzer::analyze(const std::string& password) const {
    AnalysisResult r{};
    r.length   = static_cast<int>(password.size());
    r.score    = 0;

    // Character class flags
    for (char c : password) {
        if (std::isupper(c))  r.hasUpper   = true;
        if (std::islower(c))  r.hasLower   = true;
        if (std::isdigit(c))  r.hasDigit   = true;
        if (std::ispunct(c))  r.hasSpecial = true;
    }

    // ── length scoring ────────────────────────────────────────────────────
    if      (r.length >= 20) r.score += 30;
    else if (r.length >= 16) r.score += 25;
    else if (r.length >= 12) r.score += 20;
    else if (r.length >= 8)  r.score += 10;
    else                     r.score +=  0;

    if (r.length < 8)  r.issues.push_back("Too short (minimum 8 characters)");
    if (r.length < 12) r.suggestions.push_back("Use at least 12 characters for better security");

    // ── character variety scoring ─────────────────────────────────────────
    int variety = r.hasUpper + r.hasLower + r.hasDigit + r.hasSpecial;
    r.score += variety * 10;

    if (!r.hasUpper)   r.issues.push_back("Missing uppercase letters");
    if (!r.hasLower)   r.issues.push_back("Missing lowercase letters");
    if (!r.hasDigit)   r.issues.push_back("Missing digits");
    if (!r.hasSpecial) r.suggestions.push_back("Add special characters (!@#$%^&*) for extra strength");

    // ── entropy bonus ─────────────────────────────────────────────────────
    int entropy = calcEntropy(password);
    if      (entropy >= 60) r.score += 20;
    else if (entropy >= 40) r.score += 10;
    else if (entropy >= 20) r.score +=  5;

    // ── common password penalty ───────────────────────────────────────────
    if (isCommon(password)) {
        r.score = std::min(r.score, 10);
        r.issues.push_back("This is a very common password — avoid it!");
    }

    // ── reuse penalty ─────────────────────────────────────────────────────
    if (isReused(password)) {
        r.score = std::min(r.score, 20);
        r.issues.push_back("Password was used before — choose a new one");
    }

    // ── repetition / sequential penalty ──────────────────────────────────
    bool hasRepeat = false;
    for (size_t i = 2; i < password.size(); ++i) {
        if (password[i] == password[i-1] && password[i] == password[i-2]) {
            hasRepeat = true; break;
        }
    }
    if (hasRepeat) {
        r.score -= 10;
        r.issues.push_back("Avoid repeating characters (e.g. 'aaa')");
    }

    // ── clamp & grade ─────────────────────────────────────────────────────
    r.score = std::clamp(r.score, 0, 100);

    if      (r.score >= 80) { r.level = StrengthLevel::VERY_STRONG; r.label = "Very Strong"; }
    else if (r.score >= 60) { r.level = StrengthLevel::STRONG;      r.label = "Strong";      }
    else if (r.score >= 40) { r.level = StrengthLevel::MODERATE;    r.label = "Moderate";    }
    else if (r.score >= 20) { r.level = StrengthLevel::WEAK;        r.label = "Weak";        }
    else                    { r.level = StrengthLevel::VERY_WEAK;   r.label = "Very Weak";   }

    if (r.issues.empty() && r.score >= 80)
        r.suggestions.push_back("Great password! Store it in a password manager.");

    return r;
}

// ── history management ────────────────────────────────────────────────────────
void PasswordAnalyzer::addToHistory(const std::string& password) {
    m_history.insert(hashPassword(password));
}

bool PasswordAnalyzer::isReused(const std::string& password) const {
    return m_history.count(hashPassword(password)) > 0;
}

void PasswordAnalyzer::clearHistory() {
    m_history.clear();
}

// ── suggestion generator ──────────────────────────────────────────────────────
std::string PasswordAnalyzer::suggestStronger(const std::string& /*base*/) const {
    static const std::string upper   = "ABCDEFGHJKLMNPQRSTUVWXYZ";
    static const std::string lower   = "abcdefghjkmnpqrstuvwxyz";
    static const std::string digits  = "23456789";
    static const std::string special = "!@#$%^&*-_+=?";

    std::string pool = upper + lower + digits + special;

    std::random_device rd;
    std::mt19937 rng(rd());

    // Guarantee at least one from each class
    std::string pwd;
    pwd += upper [std::uniform_int_distribution<>(0, upper.size()-1)(rng)];
    pwd += lower [std::uniform_int_distribution<>(0, lower.size()-1)(rng)];
    pwd += digits[std::uniform_int_distribution<>(0, digits.size()-1)(rng)];
    pwd += special[std::uniform_int_distribution<>(0, special.size()-1)(rng)];

    // Fill to 16 chars
    std::uniform_int_distribution<> pick(0, pool.size()-1);
    while (pwd.size() < 16) pwd += pool[pick(rng)];

    // Shuffle
    std::shuffle(pwd.begin(), pwd.end(), rng);
    return pwd;
}

// ── static helpers ────────────────────────────────────────────────────────────
std::string PasswordAnalyzer::levelToString(StrengthLevel level) {
    switch (level) {
        case StrengthLevel::VERY_WEAK:   return "Very Weak";
        case StrengthLevel::WEAK:        return "Weak";
        case StrengthLevel::MODERATE:    return "Moderate";
        case StrengthLevel::STRONG:      return "Strong";
        case StrengthLevel::VERY_STRONG: return "Very Strong";
    }
    return "Unknown";
}

std::string PasswordAnalyzer::strengthBar(int score, int width) {
    int filled = static_cast<int>(std::round(score / 100.0 * width));
    std::string bar = "[";
    bar += std::string(filled, '#');
    bar += std::string(width - filled, '-');
    bar += "] ";
    bar += std::to_string(score) + "/100";
    return bar;
}

// ── private helpers ───────────────────────────────────────────────────────────
void PasswordAnalyzer::loadCommonPasswords() {
    m_commonPasswords = {
        "password","123456","password1","12345678","qwerty","abc123",
        "monkey","1234567","letmein","trustno1","dragon","baseball",
        "iloveyou","master","sunshine","ashley","bailey","passw0rd",
        "shadow","123123","654321","superman","qazwsx","michael",
        "football","password123","admin","welcome","login","hello"
    };
}

bool PasswordAnalyzer::isCommon(const std::string& password) const {
    std::string lower = password;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    for (const auto& c : m_commonPasswords)
        if (lower == c) return true;
    return false;
}

int PasswordAnalyzer::calcEntropy(const std::string& password) const {
    // Pool size based on character classes present
    int pool = 0;
    bool u=false, l=false, d=false, s=false;
    for (char c : password) {
        if (std::isupper(c)) u=true;
        if (std::islower(c)) l=true;
        if (std::isdigit(c)) d=true;
        if (std::ispunct(c)) s=true;
    }
    if (u) pool += 26;
    if (l) pool += 26;
    if (d) pool += 10;
    if (s) pool += 32;
    if (pool == 0) return 0;
    return static_cast<int>(password.size() * std::log2(pool));
}

std::string PasswordAnalyzer::hashPassword(const std::string& password) const {
    // Simple DJB2-style hash (not cryptographic — for demo/reuse detection only)
    std::hash<std::string> h;
    return std::to_string(h(password));
}
