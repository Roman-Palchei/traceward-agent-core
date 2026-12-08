#pragma once
#include <string>
#include <cstdint>
#include <openssl/ssl.h>

struct TlsConn {
    int      sock = -1;
    SSL_CTX* ctx  = nullptr;
    SSL*     ssl  = nullptr;
};

bool TlsConnect(TlsConn& c, const char*  host, int port, int timeoutSec);
bool TlsSend(TlsConn& c, const std:: string& data);
bool TlsRecvExact(TlsConn& c, uint8_t* destination, uint32_t count);
void TlsClose(TlsConn& c);