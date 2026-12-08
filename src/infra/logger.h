#pragma once
#include <string>

enum class LogLevel {
    DEBUG = 0,
    INFO = 1,
    WARNING = 2,
    ERR = 3,
    FATAL = 4
};

struct LogConfig {
    LogLevel level = LogLevel::INFO;
    bool fileEnable = true;
    std::string filePatch = "agent.log";
    bool serverEnabled = false;
};

void LoggerInit(const std::string& filePath, LogLevel minLevel);
void LoggerConfigure(const LogConfig& config);
LogLevel StringToLevel(const std::string& s);

void LoggerSetThreadTag(const std::string& tag);
void LogMessage(LogLevel level, const std::string& message);
void LogDebug(const std::string& msg);
void LogInfo(const std::string& msg);
void LogWarning(const std::string& msg);
void LogError(const std::string& msg);
