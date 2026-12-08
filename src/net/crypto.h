#pragma once
#include <string>

enum class BadCsrKind {
    Garbage,
    WinHeader,
    Truncated,
    BadSign,
    Empty
};

bool ParseBadCsrKind(const std::string& s, BadCsrKind& out);
bool GenerateBadCsr(const std::string& keyPath, BadCsrKind kind, std::string& outCsrPem);
bool GenerateKeyAndCsr(const std::string& keyPath, std::string& outCsrPem);
bool DeleteKeyConteiner(const std::string& keyPath);