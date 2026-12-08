#pragma once
#include <string>


constexpr const char* TW_STATE_DIR   = "/var/lib/traceward";
constexpr const char* TW_CONFIG_FILE = "/var/lib/traceward/agent.conf";
constexpr const char* TW_CLIENT_KEY  = "/var/lib/traceward/client.key";
constexpr const char* TW_CLIENT_CERT = "/var/lib/traceward/client.crt";
constexpr const char* TW_CA_CERT     = "/var/lib/traceward/ca.crt";
constexpr const char* TW_LOG_FILE    = "/var/log/traceward/agent.log";

std::string ClientKeyPath(int idx = 0);
std::string ClientCertPath(int idx = 0);

bool SaveServerAddr(std::string& host, int& port);
bool LoadServerAddr(std::string& host, int& port);
std::string GetMachineFingerprint();
std::string GetAgentHostName();
bool DeleteServerAddr();