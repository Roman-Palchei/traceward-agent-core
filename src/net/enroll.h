#pragma once
#include <string>

bool DoEnroll(const char* host, int port, const std::string& token, const std::string& fingerprint, const std::string& hostname, const std::string& csrPem,
             std::string& outClientCert, std::string& outCaCert);
bool HasValidClientCert(int idx = 0);