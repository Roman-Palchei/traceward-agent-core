#include "settings.h"
#include "infra/logger.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>
#include <unistd.h>
#include <limits.h>
#include <sys/stat.h>
#include <sys/types.h>

namespace {
bool WriteFileAtomic(const std::string& path, const std::string& data, mode_t mode) {
    mkdir(TW_STATE_DIR, 0700);

    const std::string tmp = path + ".tmp";

    FILE* f = fopen(tmp.c_str(), "wb");
    if (!f) {
        LogError("Settings: open tmp failed, path=" + tmp);
        return false;
    }

    const size_t written = data.empty() ? 0 : fwrite(data.data(), 1, data.size(), f);
    const bool writeOk = (written == data.size()) && (fflush(f) == 0) && (fsync(fileno(f)) == 0);
    fclose(f);

    if (!writeOk) {
        unlink(tmp.c_str());
        LogError("Settings: chmod tmp failed, path=" + tmp);
        return false;
    }

    if (chmod(tmp.c_str(), mode) != 0) {
        unlink(tmp.c_str());
        LogError("Settings: chmod tmp failed, path=" + tmp);
        return false;
    }

    if (rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        LogError("Settings: rename failed, path" + path);
        return false;
    }
    return true;
}

bool ReadFileText(const std::string& path, std::string& out) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) {
        return false;
    }
    std::ostringstream buf;
    buf << file.rdbuf();
    out =  buf.str();
    return !out.empty();
}

std::string Trim(const std::string& s) {
    const char* ws = " \t\r\n";
    const size_t b = s.find_first_not_of(ws);
    if (b == std::string::npos) {
        return std::string();
    }
    const size_t e = s.find_last_not_of(ws);
    return s.substr(b, e - b + 1);
}
} //namespace

std::string ClientKeyPath(int idx) {
    if (idx <= 0) {
        return std::string(TW_CLIENT_KEY);
    }
    return std::string(TW_STATE_DIR) + "/client_" + std::to_string(idx) + ".key";
}

std::string ClientCertPath (int idx) {
    if (idx <= 0) {
        return std::string(TW_CLIENT_CERT);
    }
    return std::string(TW_STATE_DIR) + "/client_" + std::to_string(idx) + ".crt";
}

bool SaveServerAddr(std::string& host, int& port) {
    if (host.empty() || port <= 0 || port > 65535) {
        LogError("Settings: invalid sserver address");
        return false;
    }
    const std::string body = "ServerHost=" + host + "\n ServerPort=" + std::to_string(port) + "\n";

    if (!WriteFileAtomic(TW_CONFIG_FILE, body, 0600)) {
        return false;
    }

    LogInfo("Settings: server addr saved " + host + ":" + std::to_string(port));
    return true;
}

bool LoadServerAddr(std::string& host, int& port) {
    std::string body;
    if (!ReadFileText(TW_CONFIG_FILE, body)) {
        LogError("Setiings: config not found");
        return false;
    }

    std::string foundHost;
    int foundPort = 0;

    std::istringstream in(body);
    std::string line;
    while (std::getline(in, line)) {
        const size_t eq = line.find('=');
        if (eq == std::string::npos) continue;

        const std::string key = Trim(line.substr(0, eq));
        const std::string value = Trim(line.substr(eq + 1));

        if (key == "ServerHost") {
            foundHost = value;
        } else if (key == "ServerPort") {
            foundPort = atoi(value.c_str());
        }
    }

    if (foundHost.empty() || foundPort <= 0 || foundPort > 65535) {
        LogError("Settings: config incomplete");
        return false;
    }

    host = foundHost;
    port = foundPort;
    return true;    
}

std::string GetMachineFingerprint() {
    std::string body;
    if (!ReadFileText("/etc/machine-id", body)) {
        LogError("Settings: read /etc/machine-id failed");
        return std::string();
    }

    const std::string id = Trim(body);
    if (id.empty()) {
        LogError("Settings: machine-id empty");
    }
    return id;
}

std::string GetAgentHostName () {
    char buf[HOST_NAME_MAX + 1];
    if (gethostname(buf, sizeof(buf)) != 0) {
        LogError("Settings: gethostname failed");
        return std::string();
    }
    buf[HOST_NAME_MAX] = '\0';
    return std::string(buf);
}

bool DeleteServerAddr() {
    if (unlink(TW_CONFIG_FILE) != 0) {
        return false;
    }
    LogInfo("Setiings: server address removed");
    return true;
}