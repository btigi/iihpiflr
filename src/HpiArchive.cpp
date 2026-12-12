#include "HpiArchive.h"

extern "C" {
#include "puff.h"
}

#include <algorithm>
#include <unordered_map>
#include <unordered_set>

namespace hpi {
namespace {

constexpr std::uint32_t kHapi = 0x49504148;
constexpr std::uint32_t kSqsh = 0x48535153;
constexpr std::uint32_t kVersion1 = 0x00010000;
constexpr std::uint32_t kVersion2 = 0x00020000;
constexpr std::uint64_t kMaxDirectory = 64ull * 1024ull * 1024ull;
constexpr std::uint64_t kMaxFile = 512ull * 1024ull * 1024ull;
constexpr int kChunk = 65536;

std::uint32_t U32(const std::uint8_t* p)
{
    return static_cast<std::uint32_t>(p[0]) | (static_cast<std::uint32_t>(p[1]) << 8) |
           (static_cast<std::uint32_t>(p[2]) << 16) | (static_cast<std::uint32_t>(p[3]) << 24);
}

std::uint16_t U16(const std::uint8_t* p)
{
    return static_cast<std::uint16_t>(p[0] | (p[1] << 8));
}

void XorDecode(std::uint8_t* data, std::size_t size, std::uint64_t pos, std::uint8_t key, bool enabled)
{
    if (!enabled) {
        return;
    }
    for (std::size_t i = 0; i < size; ++i) {
        data[i] = static_cast<std::uint8_t>(data[i] ^ static_cast<std::uint8_t>(static_cast<std::uint8_t>(pos + i) ^ key));
    }
}

void ChunkDeobfuscate(std::uint8_t* data, std::size_t size)
{
    for (std::size_t i = 0; i < size; ++i) {
        data[i] = static_cast<std::uint8_t>((data[i] - static_cast<std::uint8_t>(i)) ^ static_cast<std::uint8_t>(i));
    }
}

bool Lz77(const std::uint8_t* in, std::size_t inLen, std::vector<std::uint8_t>& out, std::size_t expected)
{
    std::uint8_t window[4096] = {};
    int cursor = 1;
    std::size_t ip = 0;
    while (ip < inLen) {
        std::uint8_t tag = in[ip++];
        for (int bit = 0; bit < 8; ++bit) {
            if ((tag & 1) == 0) {
                if (ip >= inLen || out.size() >= expected) {
                    return false;
                }
                std::uint8_t value = in[ip++];
                out.push_back(value);
                window[cursor] = value;
                cursor = (cursor + 1) & 4095;
            } else {
                if (ip + 2 > inLen) {
                    return false;
                }
                std::uint16_t word = U16(in + ip);
                ip += 2;
                int pos = word >> 4;
                int length = (word & 0x0f) + 2;
                if (pos == 0) {
                    return out.size() == expected;
                }
                if (out.size() + static_cast<std::size_t>(length) > expected) {
                    return false;
                }
                for (int i = 0; i < length; ++i) {
                    std::uint8_t value = window[pos];
                    out.push_back(value);
                    window[cursor] = value;
                    cursor = (cursor + 1) & 4095;
                    pos = (pos + 1) & 4095;
                }
            }
            tag = static_cast<std::uint8_t>(tag >> 1);
        }
    }
    return false;
}

bool InflateZlib(const std::uint8_t* in, std::size_t inLen, std::vector<std::uint8_t>& out, std::size_t expected)
{
    if (inLen >= 2 && in[0] == 0x78) {
        in += 2;
        inLen -= 2;
    }
    out.assign(expected, 0);
    unsigned long destLen = static_cast<unsigned long>(expected);
    unsigned long srcLen = static_cast<unsigned long>(inLen);
    if (destLen != expected || srcLen != inLen) {
        return false;
    }
    return puff(out.data(), &destLen, in, &srcLen) == 0 && destLen == expected;
}

bool DecodePayload(std::uint8_t method, const std::uint8_t* in, std::size_t inLen, std::vector<std::uint8_t>& out,
                   std::size_t expected)
{
    if (method == 1) {
        return Lz77(in, inLen, out, expected);
    }
    if (method == 2) {
        return InflateZlib(in, inLen, out, expected);
    }
    return false;
}

class FileReader {
public:
    explicit FileReader(std::wstring path) : path_(std::move(path)) {}
    ~FileReader()
    {
        if (file_ != INVALID_HANDLE_VALUE) {
            CloseHandle(file_);
        }
    }

    HRESULT Open()
    {
        file_ = CreateFileW(path_.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file_ == INVALID_HANDLE_VALUE) {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(file_, &size) || size.QuadPart < 0) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        size_ = static_cast<std::uint64_t>(size.QuadPart);
        return S_OK;
    }

    std::uint64_t Size() const { return size_; }

    HRESULT Read(std::uint64_t offset, void* dest, std::size_t bytes) const
    {
        if (offset + bytes < offset || offset + bytes > size_) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        LARGE_INTEGER at{};
        at.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(file_, at, nullptr, FILE_BEGIN)) {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        auto* out = static_cast<std::uint8_t*>(dest);
        std::size_t got = 0;
        while (got < bytes) {
            DWORD chunk = 0;
            DWORD want = static_cast<DWORD>(std::min<std::size_t>(bytes - got, 1u << 20));
            if (!ReadFile(file_, out + got, want, &chunk, nullptr)) {
                return HRESULT_FROM_WIN32(GetLastError());
            }
            if (chunk == 0) {
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            got += chunk;
        }
        return S_OK;
    }

    HRESULT ReadDecoded(std::uint64_t offset, std::size_t bytes, std::uint8_t key, bool encrypted,
                        std::vector<std::uint8_t>& out) const
    {
        out.resize(bytes);
        if (bytes == 0) {
            return S_OK;
        }
        HRESULT hr = Read(offset, out.data(), bytes);
        if (FAILED(hr)) {
            return hr;
        }
        XorDecode(out.data(), bytes, offset, key, encrypted);
        return S_OK;
    }

private:
    std::wstring path_;
    HANDLE file_ = INVALID_HANDLE_VALUE;
    std::uint64_t size_ = 0;
};

std::string CStringAt(const std::uint8_t* buf, std::size_t size, std::size_t offset)
{
    if (offset >= size) {
        return {};
    }
    std::size_t end = offset;
    while (end < size && buf[end] != 0) {
        ++end;
    }
    if (end >= size) {
        return {};
    }
    return std::string(reinterpret_cast<const char*>(buf + offset), end - offset);
}

std::string JoinKey(const std::string& prefix, const std::string& name)
{
    std::string key = prefix.empty() ? NormalizeKey(name) : prefix + "\\" + NormalizeKey(name);
    return key;
}

std::wstring JoinDisplay(const std::wstring& prefix, const std::string& name)
{
    std::wstring leaf = DecodeLatin1(name);
    if (prefix.empty()) {
        return leaf;
    }
    return prefix + L"\\" + leaf;
}

bool DecodeChunk(const std::uint8_t* chunk, std::size_t chunkBytes, std::vector<std::uint8_t>& dest)
{
    if (chunkBytes < 19) {
        return false;
    }
    if (U32(chunk) != kSqsh) {
        return false;
    }
    std::uint8_t method = chunk[5];
    std::uint8_t encoded = chunk[6];
    std::uint32_t compressed = U32(chunk + 7);
    std::uint32_t decompressed = U32(chunk + 11);
    std::uint32_t checksum = U32(chunk + 15);
    if (19ull + compressed > chunkBytes || decompressed > kChunk) {
        return false;
    }
    std::vector<std::uint8_t> payload(chunk + 19, chunk + 19 + compressed);
    std::uint32_t sum = 0;
    for (std::uint8_t byte : payload) {
        sum += byte;
    }
    if (sum != checksum) {
        return false;
    }
    if (encoded != 0) {
        ChunkDeobfuscate(payload.data(), payload.size());
    }
    std::vector<std::uint8_t> plain;
    if (!DecodePayload(method, payload.data(), payload.size(), plain, decompressed)) {
        return false;
    }
    dest.insert(dest.end(), plain.begin(), plain.end());
    return true;
}

class Store {
public:
    HRESULT Load(const std::wstring& path, std::vector<Node>& nodes)
    {
        FileReader file(path);
        HRESULT hr = file.Open();
        if (FAILED(hr)) {
            return hr;
        }
        if (file.Size() < 20) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::uint8_t header[32] = {};
        std::size_t headerBytes = file.Size() >= 32 ? 32 : 20;
        hr = file.Read(0, header, headerBytes);
        if (FAILED(hr) || U32(header) != kHapi) {
            return FAILED(hr) ? hr : HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::uint32_t version = U32(header + 4);
        if (version == kVersion1) {
            return LoadV1(file, nodes);
        }
        if (version == kVersion2) {
            return LoadV2(file, nodes);
        }
        return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
    }

    HRESULT Read(const std::wstring& path, const Node& node, std::vector<std::uint8_t>& bytes)
    {
        FileReader file(path);
        HRESULT hr = file.Open();
        if (FAILED(hr)) {
            return hr;
        }
        if (node.version == kVersion2) {
            return ReadV2(file, node, bytes);
        }
        return ReadV1(file, node, bytes);
    }

private:
    HRESULT LoadV1(FileReader& file, std::vector<Node>& nodes)
    {
        std::uint8_t header[20] = {};
        HRESULT hr = file.Read(0, header, 20);
        if (FAILED(hr)) {
            return hr;
        }
        std::uint32_t directorySize = U32(header + 8);
        std::uint32_t decryptKey = U32(header + 12);
        std::uint32_t start = U32(header + 16);
        if (directorySize < 20 || directorySize > kMaxDirectory || start > directorySize || start >= file.Size()) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::uint8_t derived = static_cast<std::uint8_t>((decryptKey << 2) | (decryptKey >> 6));
        encrypted_ = derived != 0 && derived != 0xFF;
        key_ = derived;
        std::vector<std::uint8_t> directory(directorySize);
        std::vector<std::uint8_t> encoded;
        hr = file.ReadDecoded(start, directorySize - start, key_, encrypted_, encoded);
        if (FAILED(hr)) {
            return hr;
        }
        memcpy(directory.data() + start, encoded.data(), encoded.size());
        std::unordered_map<std::string, std::size_t> index;
        hr = WalkV1(directory.data(), directory.size(), start, "", L"", nodes, index, 0);
        return hr;
    }

    HRESULT WalkV1(const std::uint8_t* dir, std::size_t dirSize, std::uint32_t at, const std::string& prefix,
                   const std::wstring& display, std::vector<Node>& nodes, std::unordered_map<std::string, std::size_t>& index,
                   int depth)
    {
        if (depth > 64 || at + 8 > dirSize) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::uint32_t count = U32(dir + at);
        std::uint32_t entries = U32(dir + at + 4);
        if (count > 1000000 || static_cast<std::uint64_t>(entries) + static_cast<std::uint64_t>(count) * 9 > dirSize) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        for (std::uint32_t i = 0; i < count; ++i) {
            const std::uint8_t* entry = dir + entries + static_cast<std::size_t>(i) * 9;
            std::uint32_t nameAt = U32(entry);
            std::uint32_t dataAt = U32(entry + 4);
            std::uint8_t flag = entry[8];
            std::string name = CStringAt(dir, dirSize, nameAt);
            if (name.empty() || name.size() > 255) {
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            std::string key = JoinKey(prefix, name);
            std::wstring shown = JoinDisplay(display, name);
            if ((flag & 1) != 0) {
                Upsert(nodes, index, Node{key, shown, true, 0, 0, 0, 0, kVersion1});
                HRESULT hr = WalkV1(dir, dirSize, dataAt, key, shown, nodes, index, depth + 1);
                if (FAILED(hr)) {
                    return hr;
                }
            } else {
                if (dataAt + 9 > dirSize) {
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                Node node;
                node.key = key;
                node.displayPath = shown;
                node.offset = U32(dir + dataAt);
                node.size = U32(dir + dataAt + 4);
                node.method = dir[dataAt + 8];
                node.version = kVersion1;
                if (node.size > kMaxFile) {
                    return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
                }
                Upsert(nodes, index, std::move(node));
            }
        }
        return S_OK;
    }

    HRESULT LoadV2(FileReader& file, std::vector<Node>& nodes)
    {
        if (file.Size() < 32) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::uint8_t header[32] = {};
        HRESULT hr = file.Read(0, header, 32);
        if (FAILED(hr)) {
            return hr;
        }
        std::uint32_t dirAt = U32(header + 8);
        std::uint32_t dirSize = U32(header + 12);
        std::uint32_t nameAt = U32(header + 16);
        std::uint32_t nameSize = U32(header + 20);
        if (dirSize > kMaxDirectory || nameSize > kMaxDirectory) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::vector<std::uint8_t> directory;
        std::vector<std::uint8_t> names;
        hr = LoadBlob(file, dirAt, dirSize, directory);
        if (FAILED(hr)) {
            return hr;
        }
        hr = LoadBlob(file, nameAt, nameSize, names);
        if (FAILED(hr)) {
            return hr;
        }
        std::unordered_map<std::string, std::size_t> index;
        std::unordered_set<std::uint32_t> seen;
        return WalkV2(directory.data(), directory.size(), names.data(), names.size(), 0, "", L"", nodes, index, seen, 0);
    }

    HRESULT LoadBlob(FileReader& file, std::uint32_t at, std::uint32_t size, std::vector<std::uint8_t>& out)
    {
        if (size < 4 || static_cast<std::uint64_t>(at) + size > file.Size()) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::vector<std::uint8_t> raw;
        HRESULT hr = file.ReadDecoded(at, size, 0, false, raw);
        if (FAILED(hr)) {
            return hr;
        }
        if (U32(raw.data()) == kSqsh) {
            if (!DecodeChunk(raw.data(), raw.size(), out)) {
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            return S_OK;
        }
        out = std::move(raw);
        return S_OK;
    }

    HRESULT WalkV2(const std::uint8_t* dir, std::size_t dirSize, const std::uint8_t* names, std::size_t nameSize,
                   std::uint32_t at, const std::string& prefix, const std::wstring& display, std::vector<Node>& nodes,
                   std::unordered_map<std::string, std::size_t>& index, std::unordered_set<std::uint32_t>& seen, int depth)
    {
        if (depth > 64 || !seen.insert(at).second || at + 20 > dirSize) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        std::uint32_t subAt = U32(dir + at + 4);
        std::uint32_t subCount = U32(dir + at + 8);
        std::uint32_t fileAt = U32(dir + at + 12);
        std::uint32_t fileCount = U32(dir + at + 16);
        if (subCount > 1000000 || fileCount > 1000000) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        if (static_cast<std::uint64_t>(subAt) + static_cast<std::uint64_t>(subCount) * 20 > dirSize ||
            static_cast<std::uint64_t>(fileAt) + static_cast<std::uint64_t>(fileCount) * 24 > dirSize) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        for (std::uint32_t i = 0; i < subCount; ++i) {
            std::uint32_t child = subAt + i * 20;
            std::string name = CStringAt(names, nameSize, U32(dir + child));
            if (name.empty()) {
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            std::string key = JoinKey(prefix, name);
            std::wstring shown = JoinDisplay(display, name);
            Upsert(nodes, index, Node{key, shown, true, 0, 0, 0, 0, kVersion2});
            HRESULT hr = WalkV2(dir, dirSize, names, nameSize, child, key, shown, nodes, index, seen, depth + 1);
            if (FAILED(hr)) {
                return hr;
            }
        }
        for (std::uint32_t i = 0; i < fileCount; ++i) {
            const std::uint8_t* entry = dir + fileAt + static_cast<std::size_t>(i) * 24;
            std::string name = CStringAt(names, nameSize, U32(entry));
            if (name.empty()) {
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            Node node;
            node.key = JoinKey(prefix, name);
            node.displayPath = JoinDisplay(display, name);
            node.offset = static_cast<std::uint32_t>(U32(entry + 4));
            node.size = U32(entry + 8);
            node.compressedSize = U32(entry + 12);
            node.version = kVersion2;
            if (node.size > kMaxFile || node.compressedSize > kMaxFile) {
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            Upsert(nodes, index, std::move(node));
        }
        return S_OK;
    }

    static void Upsert(std::vector<Node>& nodes, std::unordered_map<std::string, std::size_t>& index, Node node)
    {
        std::string id = node.key + (node.isDirectory ? "\\*" : "");
        auto found = index.find(id);
        if (found == index.end()) {
            index.emplace(id, nodes.size());
            nodes.push_back(std::move(node));
            return;
        }
        nodes[found->second] = std::move(node);
    }

    HRESULT ReadV1(FileReader& file, const Node& node, std::vector<std::uint8_t>& bytes)
    {
        std::uint8_t header[20] = {};
        HRESULT hr = file.Read(0, header, sizeof(header));
        if (FAILED(hr)) {
            return hr;
        }
        std::uint32_t decryptKey = U32(header + 12);
        std::uint8_t derived = static_cast<std::uint8_t>((decryptKey << 2) | (decryptKey >> 6));
        bool encrypted = derived != 0 && derived != 0xFF;
        if (node.size == 0) {
            bytes.clear();
            return S_OK;
        }
        if (node.method == 0) {
            return file.ReadDecoded(node.offset, static_cast<std::size_t>(node.size), derived, encrypted, bytes);
        }
        std::uint64_t chunks = (node.size + static_cast<std::uint64_t>(kChunk) - 1) / kChunk;
        std::vector<std::uint8_t> sizes;
        hr = file.ReadDecoded(node.offset, static_cast<std::size_t>(chunks * 4), derived, encrypted, sizes);
        if (FAILED(hr)) {
            return hr;
        }
        std::uint64_t cursor = node.offset + chunks * 4;
        bytes.clear();
        bytes.reserve(static_cast<std::size_t>(node.size));
        for (std::uint64_t i = 0; i < chunks; ++i) {
            std::uint32_t stored = U32(sizes.data() + i * 4);
            if (stored < 19) {
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            std::vector<std::uint8_t> chunk;
            hr = file.ReadDecoded(cursor, stored, derived, encrypted, chunk);
            if (FAILED(hr)) {
                return hr;
            }
            if (!DecodeChunk(chunk.data(), chunk.size(), bytes)) {
                return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
            }
            cursor += stored;
        }
        if (bytes.size() != node.size) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        return S_OK;
    }

    HRESULT ReadV2(FileReader& file, const Node& node, std::vector<std::uint8_t>& bytes)
    {
        if (node.compressedSize == 0) {
            return file.ReadDecoded(node.offset, static_cast<std::size_t>(node.size), 0, false, bytes);
        }
        std::vector<std::uint8_t> chunk;
        HRESULT hr = file.ReadDecoded(node.offset, static_cast<std::size_t>(node.compressedSize), 0, false, chunk);
        if (FAILED(hr)) {
            return hr;
        }
        bytes.clear();
        if (!DecodeChunk(chunk.data(), chunk.size(), bytes) || bytes.size() != node.size) {
            return HRESULT_FROM_WIN32(ERROR_INVALID_DATA);
        }
        return S_OK;
    }

    std::uint8_t key_ = 0;
    bool encrypted_ = false;
};

} // namespace

std::string NormalizeKey(std::string_view text)
{
    std::string out;
    out.reserve(text.size());
    for (unsigned char ch : text) {
        if (ch == '/') {
            ch = '\\';
        } else if (ch >= 'A' && ch <= 'Z') {
            ch = static_cast<unsigned char>(ch - 'A' + 'a');
        }
        out.push_back(static_cast<char>(ch));
    }
    return out;
}

bool EncodeLatin1(std::wstring_view text, std::string& bytes)
{
    bytes.clear();
    bytes.reserve(text.size());
    for (wchar_t ch : text) {
        if (ch > 0xff) {
            bytes.clear();
            return false;
        }
        bytes.push_back(static_cast<char>(static_cast<unsigned char>(ch)));
    }
    return true;
}

std::wstring DecodeLatin1(std::string_view bytes)
{
    std::wstring out;
    out.reserve(bytes.size());
    for (unsigned char ch : bytes) {
        out.push_back(static_cast<wchar_t>(ch));
    }
    return out;
}

HRESULT Archive::Open(const std::wstring& filePath)
{
    path = filePath;
    nodes.clear();
    Store store;
    HRESULT hr = store.Load(filePath, nodes);
    if (FAILED(hr)) {
        nodes.clear();
    }
    return hr;
}

const Node* Archive::Find(const std::string& key, bool directory) const
{
    const Node* found = nullptr;
    for (const Node& node : nodes) {
        if (node.isDirectory == directory && node.key == key) {
            found = &node;
        }
    }
    return found;
}

HRESULT Archive::ReadFile(const Node& node, std::vector<std::uint8_t>& bytes) const
{
    if (node.isDirectory) {
        return E_INVALIDARG;
    }
    Store store;
    return store.Read(path, node, bytes);
}

} // namespace hpi
