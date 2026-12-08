#include "frame.h"
#include <functional>

std::vector<uint8_t> FrameEncode(const std::string& body) {
    if (body.empty() || body.size() > MAX_FRAME) {
        return {};
    }

    uint32_t len = (uint32_t)body.size();
    std::vector<uint8_t> out;
    out.reserve(4 + len);
    out.push_back((len >> 24) & 0xFF);
    out.push_back((len >> 16) & 0xFF);
    out.push_back((len >> 8) & 0xFF);
    out.push_back(len & 0xFF);
    out.insert(out.end(), body.begin(), body.end());

    return out;
}

bool FrameDecode(const std::function<bool(uint8_t*, uint32_t)>& readFn, std::string& outBody) {
    uint8_t lenBuf[4];
    if (!readFn(lenBuf, 4)) return false;

    uint32_t len = (static_cast<uint32_t>(lenBuf[0]) << 24) | (static_cast<uint32_t>(lenBuf[1] << 16)) | (static_cast<uint32_t>(lenBuf[2] << 8)) | static_cast<uint32_t>(lenBuf[3]);
    if (len == 0 || len > MAX_FRAME) return false;
    outBody.resize(len);
    if (!readFn((u_int8_t*)&outBody[0], len)) return false;

    return true;
}