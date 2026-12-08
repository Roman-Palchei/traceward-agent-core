#pragma once
#include <string>
#include <vector>
#include <functional>
#include <cstdint>

constexpr uint32_t MAX_FRAME = 1024 * 1024;

std::vector<uint8_t> FrameEncode(const std::string& body);

bool FrameDecode(const std::function<bool(uint8_t*, uint32_t)>& readFn, std::string& outBody);