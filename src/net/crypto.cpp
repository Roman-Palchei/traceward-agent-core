#include "crypto.h"
#include "core/settings.h"
#include "infra/logger.h"

#include <cstdio>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/err.h>

namespace {

std::string SslErr() {
    const unsigned long code = ERR_get_error();
    if (code == 0) {
        return "no openssl error";
    }
    char buf[256];
    ERR_error_string_n(code, buf, sizeof(buf));
    return std::string(buf);
}

bool BioToString(BIO* bio, std::string& out) {
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio, &data);
    if (len <= 0 || !data) {
        return false;
    }
    out.assign(data, static_cast<size_t>(len));
    return true;
}

bool WriteFileAtomic(const std::string& path, const std::string& data, mode_t mode) {
    mkdir(TW_STATE_DIR, 0700);

    const std::string tmp = path + ".tmp";
    FILE* f = fopen(tmp.c_str(), "wb");
    if (!f) {
        LogError("Crypto: open tmp failed, path=" + tmp);
        return false;
    }

    const size_t written = fwrite(data.data(), 1, data.size(), f);
    const bool writeOk = (written == data.size()) && (fflush(f) == 0) && (fsync(fileno(f)) == 0);
    fclose(f);

    if (!writeOk) {
        unlink(tmp.c_str());
        LogError("Crypto: write tmp failed, path=" + tmp);
        return false;
    }

    if (chmod(tmp.c_str(), mode) != 0) {
        unlink(tmp.c_str());
        LogError("Crypto: chmod tmp failed, path=" + tmp);
        return false;
    }

    if (rename(tmp.c_str(), path.c_str()) != 0) {
        unlink(tmp.c_str());
        LogError("Crypto: rename failed, path=" + tmp);
        return false;
    }
    return true;
}

std::string ReplaceAll(const std::string& src, const std::string& from, const std::string& to) {
    std::string out = src;
    size_t pos = 0;
    while ((pos = out.find(from, pos)) != std::string::npos) {
        out.replace(pos, from.size(), to);
        pos += to.size();
    }
    return out;    
}

bool GenerateCsrSignedWithOtherKey(const std::string& keyPath, std::string& outCsrPem) {
    bool success    = false;
    bool keyWritten = false;

    EVP_PKEY* real  = nullptr;
    EVP_PKEY* other = nullptr;
    X509_REQ* req   = nullptr;
    BIO* bioKey     = nullptr;
    BIO* bioCsr     = nullptr;

    real = EVP_EC_gen("P-256");
    if (!real) {
        LogError("Crypto: badsign EVP_EC_gen real failed, " + SslErr());
        goto cleanup;
    }

    other = EVP_EC_gen("P-256");
    if (!other) {
        LogError("Crypto: badsign EVP_EC_gen other failed, " + SslErr());
        goto cleanup;
    }

    bioKey = BIO_new(BIO_s_mem());
    if (!bioKey) {
        LogError("Crypto: badsign BIO_new key failed, " + SslErr());
        goto cleanup;
    }

    if (PEM_write_bio_PrivateKey(bioKey, real, nullptr, nullptr, 0, nullptr, nullptr)) {
        LogError("Crypto: badsign PEM_write_bio_PrivateKey failed, " + SslErr());
        goto cleanup;
    }

    {
        std::string keyPem;
        if (!BioToString(bioKey, keyPem)) {
            LogError("Crypto: badsign read key BIO failed");
            goto cleanup;
        }
        if (!WriteFileAtomic(keyPath, keyPem, 0600)) {
            goto cleanup;
        }
        keyWritten = true;
    }

    req = X509_REQ_new();
    if (!req) {
        LogError("Crypto: badsign X509_REQ_new failed, " + SslErr());
        goto cleanup;
    }

    if (X509_REQ_set_version(req, 0) != 1) {
        LogError("Crypto: badsign set_version failed, " + SslErr());
        goto cleanup;
    }

    if (X509_NAME_add_entry_by_txt(X509_REQ_get_subject_name(req), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("pending"), -1, -1, 0) != 1) {
        LogError("Crypto: badsign set subject CN failed, " + SslErr());
        goto cleanup;
    }

    if (X509_REQ_set_pubkey(req, real) != 1) {
        LogError("Crypto: badsign set_pubkey failed, " + SslErr());
        goto cleanup;
    }

    if (X509_REQ_sign(req, other, EVP_sha256()) == 0) {
        LogError("Crypto: badsign X509_REQ_sign failed, " + SslErr());
        goto cleanup;
    }

    bioCsr = BIO_new(BIO_s_mem());
    if (!bioCsr) {
        LogError("Crypto: badsign BIO_new csr failed, " + SslErr());
        goto cleanup;
    }

    if (PEM_write_bio_X509_REQ(bioCsr, req) != 1) {
        LogError("Crypto: badsign PEM_write_bio_X509_REQ failed, " + SslErr());
        goto cleanup;
    }

    if (!BioToString(bioCsr, outCsrPem)) {
        LogError("Crypto: badsign read csr BIO failed");
        goto cleanup;
    }

    success = true;
cleanup:
    if (bioCsr) BIO_free(bioCsr);
    if (bioKey) BIO_free(bioKey);
    if (req)    X509_REQ_free(req);
    if (other)  EVP_PKEY_free(other);
    if (real)   EVP_PKEY_free(real);

    if (!success & keyWritten) {
        DeleteKeyConteiner(keyPath);
    }
    return success;
}
} //namespace

bool GenerateKeyAndCsr(const std::string& keyPath, std::string& outCsrPem) {
    bool success = false;
    bool keyWritten = false;

    EVP_PKEY* pkey   = nullptr;
    X509_REQ* req    = nullptr;
    BIO*      bioKey = nullptr;
    BIO*      bioCsr = nullptr;

    pkey = EVP_EC_gen("P-256");
    if (!pkey) {
        LogError("Crypto: EVP_EC_gen P-256 failed, " + SslErr());
        goto cleanup;
    }

    bioKey = BIO_new(BIO_s_mem());
    if (!bioKey) {
        LogError("Crypto: BIO_new key failed, " + SslErr());
        goto cleanup;
    }

    if (PEM_write_bio_PrivateKey(bioKey, pkey, nullptr, nullptr, 0, nullptr, nullptr) != 1) {
        LogError("Crypto: PEM_write_bio_PrivateKey failed, " + SslErr());
        goto cleanup;
    }

    {
        std::string keyPem;
        if (!BioToString(bioKey, keyPem)) {
            LogError("Crypto: read key BIO failed");
            goto cleanup;
        }
        if (!WriteFileAtomic(keyPath, keyPem, 0600)) {
            goto cleanup;
        }
        keyWritten = true;
    }

    req = X509_REQ_new();
    if (!req) {
        LogError("Crypto: X509_REQ_new failed, " + SslErr());
        goto cleanup;
    }

    if (X509_REQ_set_version(req, 0) != 1) {
        LogError("Crypto: X509_REQ_set_version failed, " + SslErr());
        goto cleanup;
    }

    if (X509_NAME_add_entry_by_txt(X509_REQ_get_subject_name(req), "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("pending"), -1, -1, 0) != 1 ) {
        LogError("Crypto: set subject CN failed, " + SslErr());
        goto cleanup;
    }

    if (X509_REQ_set_pubkey(req, pkey) != 1) {
        LogError("Crypto: X509_REQ_set_pubkey failed, " + SslErr());
        goto cleanup;
    }

    if (X509_REQ_sign(req, pkey, EVP_sha256()) == 0) {
        LogError("Crypto: X509_REQ_sign failed, " + SslErr());
        goto cleanup;
    }

    bioCsr = BIO_new(BIO_s_mem());
    if (!bioCsr) {
        LogError("Crypto: BIO_new csr failed, " + SslErr());
        goto cleanup;
    }

    if (PEM_write_bio_X509_REQ(bioCsr, req) != 1) {
        LogError("Crypto: PEM_wriote_bio_X509_REQ failed " + SslErr());
        goto cleanup;
    }

    if (!BioToString(bioCsr, outCsrPem)) {
        LogError("Crypto: read csr BIO failed");
        goto cleanup;
    }

    LogInfo("Crypto CSR Generated (" + std::to_string(outCsrPem.size()) + "bytes)");
    success = true;

cleanup:
    if (bioCsr) BIO_free(bioCsr);
    if (bioKey) BIO_free(bioKey);
    if (req)    X509_REQ_free(req);
    if (pkey)   EVP_PKEY_free(pkey);

    if (!success && keyWritten) {
        LogInfo("Crypto: CSR generation failed, removing created key");
        DeleteKeyConteiner(keyPath);
    }

    return success;
}

bool DeleteKeyConteiner(const std::string& keyPath) {
    if (unlink(keyPath.c_str()) != 0) {
        return true;
    }

    LogInfo("Crypto: key container removed");
    return true;
}

bool ParseBadCsrKind(const std::string& s, BadCsrKind& out) {
    if (s == "garbage") {
        out = BadCsrKind::Garbage;
        return true;
    }

    if (s == "winheader") {
        out = BadCsrKind::WinHeader;
        return true;
    }

    if (s == "truncated") {
        out = BadCsrKind::Truncated;
        return true;
    }

    if (s == "badsign") {
        out = BadCsrKind::BadSign;
        return true;
    }

    if (s == "empty") {
        out = BadCsrKind::Empty;
        return true;
    }

    return false;
}

bool GenerateBadCsr(const std::string& keyPath, BadCsrKind kind, std::string& outCsrPem) {
    if (kind == BadCsrKind::BadSign) {
        if (!GenerateCsrSignedWithOtherKey(keyPath, outCsrPem)) {
            return false;
        }
        LogInfo("Crypto: bad CSR generated kind=badsign (" + std::to_string(outCsrPem.size()) + "bytes)");
        return true;
    }

    std::string good;
    if (!GenerateKeyAndCsr(keyPath, good)) {
        return false;
    }

    switch (kind) {
    case BadCsrKind::Empty:
        outCsrPem.clear();
        break;
    case BadCsrKind::Garbage:
        outCsrPem = "this is not a certificate request\n";
        break;
    case BadCsrKind::WinHeader:
        outCsrPem = ReplaceAll(good, "CERTIFICATE REQUEST", "NEW CERTIFICATE REQUEST");
        break;
    case BadCsrKind::Truncated:
        outCsrPem = good.substr(0, good.size() / 2);
        break;
    
    default:
        LogError("Crypto: unknown BadCsrKind");
        return false;
    }

    LogInfo("Ctypto: bad CSR generated (" + std::to_string(outCsrPem.size()) + "bytes)");
    return true;
}