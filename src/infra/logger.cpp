#include "logger.h"
#include <fstream>
#include <ctime>
#include <mutex>
#include <sys/stat.h>
#include <sys/types.h>

namespace {
    std::string g_logPath = "agent.log";
    std::mutex g_sinkMutex;
    thread_local std::string g_threadTag;
    LogLevel g_minLevel = LogLevel::INFO;
    bool g_fileEnabled = true;
    bool g_serverEnabled = false;

    std::string LeveToString(LogLevel level) {
        switch (level)
        {
        case LogLevel::DEBUG:   return "DEBUG";
        case LogLevel::INFO:    return "INFO";
        case LogLevel::WARNING: return "WARNING";
        case LogLevel::ERR:     return "ERROR";
        case LogLevel::FATAL:   return "FATAL";        
        default:                return "UNKNOWN";
        }
    }

    void EnsgureParentDir(const std::string& path) {
        const size_t slash = path.find_last_of('/');
        if (slash == std::string::npos || slash == 0){
            return;
        }

        mkdir(path.substr(0, slash).c_str(), 0750);
    }
} //namespace

std::string CurrentTimestamp() {
    time_t now = time(NULL);
    struct tm t;
    localtime_r(&now, &t);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", &t);
    return std::string(buf);
}

void FileSink(const std::string& line) {
    std::ofstream file(g_logPath, std::ios::app);
    if (file.is_open()) {
        file << line << "\n";
    }
}

LogLevel StringToLevel(const std::string& s) {
    if (s == "DEBUG")   return LogLevel::DEBUG;
    if (s == "INFO")    return LogLevel::INFO;
    if (s == "WARNING") return LogLevel::WARNING;
    if (s == "ERROR")   return LogLevel::ERR;
    if (s == "FATAL")   return LogLevel::FATAL;
    return LogLevel::INFO;
}

void ServerSink(const std::string& line) {
    (void)line;
}

void LoggerInit(const std::string& filePath, LogLevel minLevel) {
    g_logPath = filePath;
    g_minLevel = minLevel;
    EnsgureParentDir(g_logPath);
}

void LoggerConfigure(const LogConfig& config) {
    g_minLevel = config.level;
    g_logPath = config.filePatch;
    g_fileEnabled = config.fileEnable;
    g_serverEnabled = config.serverEnabled;

    EnsgureParentDir(g_logPath);

    LogInfo("Logger: reconfigure from config");
}

void LoggerSetThreadTag(const std::string& tag) {
    g_threadTag = tag;
}

void LogMessage(LogLevel level, const std::string& message) {
    if (level < g_minLevel) {
        return;
    }

    std::string line = "[" + CurrentTimestamp() + "] [" + LeveToString(level) + "]";
    if (!g_threadTag.empty()) {
        line += "[" + g_threadTag + "] ";
    }

    line += message;

    std::lock_guard<std::mutex> lock(g_sinkMutex);

    if (g_fileEnabled) {
        FileSink(line);
    }

    if (g_serverEnabled) {
        ServerSink(line);
    }
}

void LogDebug(const std::string& msg) {
    LogMessage(LogLevel::DEBUG, msg);
}

void LogInfo(const std::string& msg) {
    LogMessage(LogLevel::INFO, msg);
}

void LogWarning(const std::string& msg) {
    LogMessage(LogLevel::WARNING, msg);
}

void LogError(const std::string& msg) {
    LogMessage(LogLevel::ERR, msg);
}

void LogFatal(const std::string& msg) {
    LogMessage(LogLevel::FATAL, msg);
}