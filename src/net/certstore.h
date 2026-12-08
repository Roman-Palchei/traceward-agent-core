#pragma once
#include <string>

bool SaveClientCert(const std::string& certPem, int idx = 0);
bool SaveCaCert(const std::string& caPem);

bool FindClientCert(std::string& outPem, int ibx = 0);
bool FindCaCert(std::string& outPem);

bool DeleteClientCert(int idx = 0);
bool DeleteCaCert();