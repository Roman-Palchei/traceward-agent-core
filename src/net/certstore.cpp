#include "certstore.h"
#include "core/settings.h"
#include "infra/logger.h"

#include <cstdio>
#include <fstream>
#include <sstream>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

namespace {
bool WriteFileAtomic(const std::string& path, const std::string& data, mode_t mode) {
    mkdir(TW_STATE_DIR, 0700);

    const std::string tmp = path + ".tmp" + std::to_string(getpid()) + "." + std::to_string(gettid());

    FILE* f = fopen(tmp.c_str(), "wb");
    if(!f) {
        LogError("CertStore: open tmp failed, path=" + tmp);
        return false;
    }

    const size_t written = fwrite(data.data(), 1,data.size(), f);
    const bool writeOk = (written == data.size()) && (fflush(f) == 0) && (fsync(fileno(f)) == 0);
    fclose(f);

    if (!writeOk) {
        unlink(tmp.c_str());
        LogError("CertStore: write tmp filed, path=" + tmp);
        return false;
    }

    if (chmod(tmp.c_str(), mode) != 0) {
        unlink(tmp.c_str());
        LogError("CertStore: chmod tmp failed. path=" + tmp);
        return false;
    }

    if (rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        LogError("CertStore: rename fauled, path=" + path);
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
    out = buf.str();
    return !out.empty();
}

bool IsParsablePem(const std::string& pem) {
    BIO* bio = BIO_new_mem_buf(pem.data(), static_cast<int>(pem.size()));
    if (!bio) {
        return false;
    }
    
    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);

    if (!cert) {
        return false;
    }

    X509_free(cert);
    return true;
}
} //namespace

bool SaveClientCert(const std::string& certPem, int idx) {
    if (!IsParsablePem(certPem)) {
        LogError("CertStore: client cert is not valid PEM");
        return false;
    }

    const std::string path = ClientCertPath(idx);
    if (!WriteFileAtomic(ClientCertPath(idx), certPem, 0644)) {
        return false;
    }

    LogInfo("CertStore: client cert saved, path=" + path);
    return true;
}

bool SaveCaCert(const std::string& caPem) {
    if (!IsParsablePem(caPem)) {
        LogError("CertStore: ca cert is not valid PEM");
        return false;
    }

    if (!WriteFileAtomic(TW_CA_CERT, caPem, 0644)) {
        return false;
    }

    LogInfo("CertStore: CA csert saved");
    return true;
}

bool FindClientCert(std::string& outPem, int idx) {
    return ReadFileText(ClientCertPath(idx), outPem);
}

bool FindCaCert(std::string& outPem) {
    return ReadFileText(TW_CA_CERT, outPem);
}

bool DeleteClientCert(int idx) {
    const std::string path = ClientCertPath(idx);
    if (unlink(path.c_str()) != 0) {
        return false;
    }
    LogInfo("CertStore: client cert removed, path=" + path);
    return true;
}

bool DeleteCaCert() {
    if (unlink(TW_CA_CERT) != 0) {
        return false;
    }
    LogInfo("CertStore: ca cert removed");
    return true;
}