#include "enroll.h"
#include "tls.h"
#include "frame.h"
#include "certstore.h"
#include "core/settings.h"
#include "infra/logger.h"
#include "channel.pb.h"

#include <cstring>
#include <unistd.h>
#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>

using namespace traceward::channel::v1;
static constexpr int ENROLL_IO_TIMEOUT = 30;

bool DoEnroll(const char* host, int port, const std::string& token, const std::string& fingerprint, const std::string& hostname, const std::string& csrPem,
              std::string& outClientCert, std::string& outCaCert) {
    TlsConn c;
    if (!TlsConnect(c, host, port, ENROLL_IO_TIMEOUT)) {
        LogError("Enroll: TLS connect failed");
        TlsClose(c);
        return false;
    }

    bool ok = false;

    Envelope env;
    env.set_id(1);
    EnrollRequest* req = env.mutable_enroll_request();
    req->set_token(token);
    req->set_fingerprint(fingerprint);
    req->set_hostname(hostname);
    req->set_csr_pem(csrPem);

    const auto bodySize = env.ByteSizeLong();
    if (bodySize == 0 || bodySize > MAX_FRAME) {
        LogError("Enroll: invalid request size before serialization=" + std::to_string(bodySize));
        TlsClose(c);
        return false;
    }

    std::string body;
    if (!env.SerializeToString(&body)) {
        LogError("Enroll: serialize failed");
        TlsClose(c);
        return false;
    }

    std::vector<uint8_t> framed = FrameEncode(body);
    if (framed.empty()) {
        LogError("Enroll: invalid request body size=" + std::to_string(body.size()));
        TlsClose(c);
        return false;
    }

    std::string toSend((char*)framed.data(), framed.size());
    if (!TlsSend(c, toSend)) {
        LogError("Enroll: send failed");
        TlsClose(c);
        return false;
    }

    LogInfo("Enroll reques send (" + std::to_string(body.size()) + "bytes)");

    std::string respBody;
    const auto readExact = [&c](uint8_t* destination, uint32_t count) {
        return TlsRecvExact(c, destination, count);
    };

    if (!FrameDecode(readExact, respBody)) {
        LogError("Enroll: frame read failed");
        TlsClose(c);
        return false;
    }

    Envelope resp;
    if (!resp.ParseFromString(respBody)) {
        LogError("Enroll: parse response failed");
        TlsClose(c);
        return false;
    }

    if (resp.payload_case() != Envelope::kEnrollResponse) {
        LogError("Enroll: unexpected payload " + std::to_string(resp.payload_case()));
        TlsClose(c);
        return false;
    }

    const EnrollResponse r = resp.enroll_response();
    if (r.accepted()) {
        outClientCert = r.client_cert_pem();
        outCaCert = r.ca_cert_pem();
        LogInfo("Enroll: ACCEPTED, crt " + std::to_string(outClientCert.size()) + " bytes");
        ok = true;
    } else {
        LogError("Enroll: REJECTED: " + r.reason());
    }
    
    TlsClose(c);
    return ok;
}

bool HasValidClientCert(int idx) {
    std::string certPem;
    if (!FindClientCert(certPem, idx)) {
        LogInfo("EnrolleCheck: valid client cert NOT found");
        return false;
    }

    BIO* bio = BIO_new_mem_buf(certPem.data(), static_cast<int>(certPem.size()));
    if (!bio) {
        LogError("EnrolleCheck: BIO_new_mem_buf failed");
        return false;
    }

    X509* cert = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);

    if (!cert) {
        LogError("EnrolleCheck: parse client cert failed");
        return false;
    }

    bool found = false;

    char issue[256];
    issue[0] = '\0';
    X509_NAME_oneline(X509_get_issuer_name(cert), issue, sizeof(issue));

    if (std::string(issue).find("Traceward CA") != std::string::npos) {
        if (access(ClientKeyPath(idx).c_str(), R_OK) == 0) {
            if (X509_cmp_current_time(X509_get0_notBefore(cert)) < 0 && X509_cmp_current_time(X509_get0_notAfter(cert)) > 0) {
                found = true;
            }
        }
    }

    X509_free(cert);

    LogInfo(std::string("EnrolleCheck: valid client cert ") + (found ? "FOUND" : "NOT found"));
    return found;
}