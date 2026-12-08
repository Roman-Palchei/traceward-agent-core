#include "tls.h"
#include "infra/logger.h"

#include <cstring>
#include <netdb.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>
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

bool TcpConnect(int& outSock, const char* host, int port, int timeoutSec) {
    const std::string portStr = std::to_string(port);
    addrinfo hints;
    std::memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    addrinfo* list = nullptr;
    const int rc = getaddrinfo(host, portStr.c_str(), &hints, &list);
    if (rc != 0 || !list) {
        LogError(std::string("Tls: getaddrinfo failed,") + gai_strerror(rc));
        return false;
    }

    int sock = -1;
    for (addrinfo* it = list; it != nullptr; it = it->ai_next) {
        sock = socket(it->ai_family, it->ai_socktype, it->ai_protocol);
        if (sock < 0) {
            continue;
        }

        timeval tv;
        tv.tv_sec = timeoutSec;
        tv.tv_usec = 0;
        setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

        if (connect(sock, it->ai_addr, it->ai_addrlen) == 0) {
            break;
        }

        close(sock);
        sock = -1;
    }

    freeaddrinfo(list);

    if (sock < 0) {
        LogError("Tls: tcp connect failed to " + std::string(host) + ":" + portStr);
        return false;
    }

    outSock = sock;
    return true;
}
}//namespace

bool TlsConnect(TlsConn& c, const char* host, int port,  int timeoutSec) {
    if (!TcpConnect(c.sock, host, port, timeoutSec)) {
        return false;
    }

    c.ctx = SSL_CTX_new(TLS_client_method());
    if (!c.ctx) {
        LogError("Tls: SSL_new failed, " + SslErr());
        TlsClose(c);
        return false;
    }

    SSL_CTX_set_min_proto_version(c.ctx, TLS1_2_VERSION);
    SSL_CTX_set_verify(c.ctx, SSL_VERIFY_NONE, nullptr);

    c.ssl = SSL_new(c.ctx);
    if (!c.ssl) {
        LogError("Tls: SSL_CTX_new failed, " + SslErr());
        TlsClose(c);
        return false;
    }
    
    if (SSL_set_tlsext_host_name(c.ssl, host) != 1) {
        LogError("Tls: SNI set failed, " + SslErr());
        TlsClose(c);
        return false;
    }

    if (SSL_set_fd(c.ssl, c.sock) != 1) {
        LogError("Tls: SSL_set_fd failed, " + SslErr());
        TlsClose(c);
        return false;
    }

    if (SSL_connect(c.ssl) != 1) {
        LogError("Tls: handshake failed, " + SslErr());
        TlsClose(c);
        return false;
    }

    LogInfo("Tls: connected do " + std::string(host) + ":" + std::to_string(port) + " proto=" + SSL_get_version(c.ssl));
    return true;
}

bool TlsSend(TlsConn& c, const std::string&  data) {
    if (!c.ssl || data.empty()) {
        return false;
    }

    size_t sent = 0;
    while (sent < data.size()) {
        const int n = SSL_write(c.ssl, data.data() + sent, static_cast<int>(data.size() - sent));
        if (n <= 0) {
            LogError("Tls SSL_write failed, err=" + std::to_string(SSL_get_error(c.ssl, n)) + " " + SslErr());
            return false;
        }

        sent += static_cast<size_t>(n);
    }
    
    return true;
}

bool TlsRecvExact(TlsConn& c, uint8_t* destination, uint32_t count) {
    if (!c.ssl || (count > 0 && !destination)) {
        return false;
    }

    uint32_t got = 0;
    while (got < count) {
        const int n = SSL_read(c.ssl, destination + got, static_cast<int>(count - got));
        if (n <= 0) {
            const int err = SSL_get_error(c.ssl, n);
            if (err == SSL_ERROR_ZERO_RETURN) {
                LogError("Tls: peer closed, got=" + std::to_string(got) + " of " + std::to_string(count));
            } else {
                LogError("Tls: SSL_read failed, err=" + std::to_string(err) + " " + SslErr());
            }
            return false;
        }
        got += static_cast<uint32_t>(n);
    }
    return true;
}

void TlsClose(TlsConn& c) {
    if (c.ssl) {
        SSL_shutdown(c.ssl);
        SSL_free(c.ssl);
        c.ssl = nullptr;
    }

    if (c.ctx) {
        SSL_CTX_free(c.ctx);
        c.ctx = nullptr;
    }

    if (c.sock >= 0) {
        close(c.sock);
        c.sock = -1;
    }
}