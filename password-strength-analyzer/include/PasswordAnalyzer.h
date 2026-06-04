#pragma once
#include <string>
#include <vector>
#include <unordered_set>

enum class StrengthLevel {
    VERY_WEAK,
    WEAK,
    MODERATE,
    STRONG,
    VERY_STRONG
};

struct AnalysisResult {
    int score;                          // 0–100
    StrengthLevel level;
    std::string label;
    std::vector<std::string> issues;
    std::vector<std::string> suggestions;
    bool hasUpper, hasLower, hasDigit, hasSpecial;
    int length;
};

class PasswordAnalyzer {
public:
    PasswordAnalyzer();

    // Core analysis
    AnalysisResult analyze(const std::string& password) const;

    // Password history (optional reuse check)
    void addToHistory(const std::string& password);
    bool isReused(const std::string& password) const;
    void clearHistory();

    // Suggest a stronger password
    std::string suggestStronger(const std::string& base = "") const;

    // Static helpers
    static std::string levelToString(StrengthLevel level);
    static std::string strengthBar(int score, int width = 20);

private:
    std::unordered_set<std::string> m_history;
    std::vector<std::string> m_commonPasswords;

    void loadCommonPasswords();
    bool isCommon(const std::string& password) const;
    int calcEntropy(const std::string& password) const;
    std::string hashPassword(const std::string& password) const;
};
