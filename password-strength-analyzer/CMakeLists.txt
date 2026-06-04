cmake_minimum_required(VERSION 3.14)
project(PasswordStrengthAnalyzer VERSION 1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ── Library (shared logic) ───────────────────────────────────────────────────
add_library(analyzer_lib
    src/PasswordAnalyzer.cpp
)
target_include_directories(analyzer_lib PUBLIC include)

# ── Main executable ──────────────────────────────────────────────────────────
add_executable(password_analyzer src/main.cpp)
target_link_libraries(password_analyzer PRIVATE analyzer_lib)

# ── Tests ────────────────────────────────────────────────────────────────────
enable_testing()
add_executable(test_analyzer tests/test_analyzer.cpp)
target_link_libraries(test_analyzer PRIVATE analyzer_lib)
add_test(NAME AnalyzerTests COMMAND test_analyzer)
