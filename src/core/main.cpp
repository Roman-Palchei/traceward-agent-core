#include "settings.h"
#include "infra/logger.h"
#include "net/crypto.h"
#include "net/certstore.h"
#include "net/enroll.h"

#include <cstdlib>
#include <thread>
#include <vector>
#include <atomic>
#include <cstring>
#include <string>
#include <unistd.h>

namespace {

constexpr int ENROLL_PORT = 2113;
constexpr int CHANNEL_PORT = 2112;

enum InstallResult {
    INSTALL_OK            = 0,
    INSTALL_ARGS_INVALID  = 1,
    INSTALL_NOT_ROOT      = 2,
    INSTALL_TOKEN_INVALID = 3,
    INSTALL_CERT_FAILED   = 4,
    INSTALL_ENROLL_FAILED = 5
};

bool StartWith(const std::string& s, const char* prefix) {
    const size_t n = std::strlen(prefix);
    return s.size() >= n && s.compare(0, n, prefix) == 0;
}

void PrintUsage() {
    fprintf(stderr, "usage: traceward-agent --install --server=HOST[:PORT] --token=TOKEN\n");
    fprintf(stderr, "       [--fingerprint=F] [--hostname=H] [--bad-csr=garbage|winheader|truncated|badsign|empty] [--repeat=N] [--parallel=N]\n");
}

int DoInstall(const std::string& host, int channelPort, const std::string& token, int idx, const std::string& fpOverride, const std::string& hostOvrride, bool useBadCsr, BadCsrKind badKind) {
    if (geteuid() != 0) {
        LogError("Install: root priviges required");
        return INSTALL_NOT_ROOT;
    }

    if (token.empty()) {
        LogError("Install: token is empty");
        return INSTALL_TOKEN_INVALID;
    }

    const std::string keyPath = ClientKeyPath(idx);

    const std::string fp = fpOverride.empty() ? GetMachineFingerprint() : (idx > 0 ? fpOverride + "-" + std::to_string(idx) : fpOverride);

    const std::string hn = hostOvrride.empty() ? GetAgentHostName() : (idx > 0 ? hostOvrride + "-" + std::to_string(idx) : hostOvrride);

    if (idx == 0){
        std::string hostCopy = host;
        int portCopy = channelPort;
        if (!SaveServerAddr(hostCopy, portCopy)) {
            LogError("Install: save server addr failed");
            return INSTALL_ARGS_INVALID;
        }
    }

    if (HasValidClientCert(idx)) {
        LogInfo("Install: cert already present, skipping enrole");
        return INSTALL_OK;
    }

    std::string csr;
    const bool csrOk = useBadCsr ? GenerateBadCsr(keyPath, badKind, csr) : GenerateKeyAndCsr(keyPath, csr);
    if (!csrOk) {
        LogError("Install: CSR generation failed");
        return INSTALL_CERT_FAILED;
    }

    std::string clientCert;
    std::string caCert;

    if (!DoEnroll(host.c_str(), ENROLL_PORT, token, fp, hn, csr, clientCert, caCert)) {
        LogError("Install: enroll filed");
        DeleteKeyConteiner(TW_CLIENT_KEY);
        return INSTALL_ENROLL_FAILED;
    }

    if (!SaveClientCert(clientCert, idx)) {
        LogError("Install: SaveClientCert failed");
        DeleteKeyConteiner(TW_CLIENT_KEY);
        return INSTALL_CERT_FAILED;
    }

    if (!SaveCaCert(caCert)) {
        LogError("Install: SaveCaCert failed");
        DeleteClientCert(idx);
        DeleteCaCert();
        DeleteKeyConteiner(keyPath);
        return INSTALL_CERT_FAILED;
    }

    LogInfo("Install: enroll completed");
    return INSTALL_OK;
}
} //namespace

int main(int argc, char* argv[]) {
    LoggerInit(TW_LOG_FILE, LogLevel::DEBUG);

    bool install = false;
    std::string server;
    std::string token;
    std::string fpOverride;
    std::string hostOverride;
    std::string badCsr;
    int repeat = 1;
    int parallel = 1;

    for (int i = 1; i < argc; ++i) {
        const std::string arg = argv[i];

        if (arg == "--install") {
            install = true;
        } else if (StartWith(arg, "--server=")) {
            server = arg.substr(std::strlen("--server="));
        } else if (StartWith(arg, "--token=")) {
            token = arg.substr(std::strlen("--token="));
        } else if (StartWith(arg, "--fingerprint=")) {
            fpOverride = arg.substr(std::strlen("--fingerprint="));
        } else if (StartWith(arg, "--hostname=")) {
            hostOverride = arg.substr(std::strlen("--hostname="));
        } else if (StartWith(arg, "--bad-csr=")) {
            badCsr = arg.substr(std::strlen("--bad-csr="));
        } else if (StartWith(arg, "--repeat=")) {
            repeat = atoi(arg.substr(std::strlen("--repeat=")).c_str());
        } else if (StartWith(arg, "--parallel=")) {
            parallel = atoi(arg.substr(std::strlen("--parallel=")).c_str());
        } else {
            fprintf(stderr, "unknown argument: %s\n", arg.c_str());
            PrintUsage();
            return INSTALL_ARGS_INVALID;
        }
    }

    if (!install || server.empty() || token.empty()) {
        PrintUsage();
        return INSTALL_ARGS_INVALID;
    }

    std::string host = server;
    int channelPort = CHANNEL_PORT;

    const size_t colon = server.find(":");
    if (colon != std::string::npos) {
        host = server.substr(0, colon);
        channelPort = atoi(server.substr(colon + 1).c_str());
    }

    if (host.empty() || channelPort <= 0 || channelPort > 65535) {
        fprintf(stderr, "invalid --server value: %s\n", server.c_str());
        return INSTALL_ARGS_INVALID;
    }
    
    if (repeat < 1 ||  parallel < 1) {
        fprintf(stderr, "--repeate and --parallel must be >= 1\n");
        return INSTALL_ARGS_INVALID;
    }

    BadCsrKind badKind = BadCsrKind::Garbage;
    const bool useBadCsr = !badCsr.empty();
    if (useBadCsr && !ParseBadCsrKind(badCsr, badKind)) {
        fprintf(stderr, "invalid --bad-csr value: %s\n", badCsr.c_str());
        return INSTALL_ARGS_INVALID;
    }

    if (repeat == 1 && parallel == 1) {
        const int rc = DoInstall(host, channelPort, token, 0, fpOverride, hostOverride, useBadCsr, badKind);
        if (rc != INSTALL_OK) {
            fprintf(stderr, "install failed, code=%d, see %s\n", rc, TW_LOG_FILE);
        }
        return rc;
    }

    std::atomic<int> okCount{0};
    std::atomic<int> failCount{0};

    std::vector<std::thread> pool;
    pool.reserve(static_cast<size_t>(parallel));

    for (int t = 0; t < parallel; ++t) {
        pool.emplace_back([&, t](){
            LoggerSetThreadTag("t" + std::to_string(t + 1));
            for (int i = 0; i < repeat; ++i){
                const int idx = t * repeat + i + 1;
                const int rc = DoInstall(host, channelPort, token, idx, fpOverride, hostOverride, useBadCsr, badKind);
                if (rc == INSTALL_OK) {
                    ++okCount;
                } else {
                    ++failCount;
                    LogError("Test: idx=" + std::to_string(idx) + " faile, code=" + std::to_string(rc));
                }
            }
        });
    }

    for (auto& th : pool) {
        th.join();
    }

    fprintf(stderr, "enrolls: total=%d ok=%d fail=%d\n", repeat * parallel, okCount.load(), failCount.load());
    
    return failCount.load() == 0 ? INSTALL_OK : INSTALL_ENROLL_FAILED;
}