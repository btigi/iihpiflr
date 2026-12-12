#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>
#include <windows.h>

namespace hpi {

struct Node {
    std::string key;
    std::wstring displayPath;
    bool isDirectory = false;
    std::uint64_t size = 0;
    std::uint64_t offset = 0;
    std::uint64_t compressedSize = 0;
    std::uint8_t method = 0;
    std::uint32_t version = 0;
};

class Archive {
public:
    std::wstring path;
    std::vector<Node> nodes;

    HRESULT Open(const std::wstring& filePath);
    const Node* Find(const std::string& key, bool directory) const;
    HRESULT ReadFile(const Node& node, std::vector<std::uint8_t>& bytes) const;
};

std::string NormalizeKey(std::string_view text);
bool EncodeLatin1(std::wstring_view text, std::string& bytes);
std::wstring DecodeLatin1(std::string_view bytes);

} // namespace hpi
