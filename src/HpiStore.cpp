#include "HpiArchive.h"
#include "Archive.h"

#include <algorithm>
#include <memory>
#include <wrl/implements.h>

namespace {

class MemoryStream : public Microsoft::WRL::RuntimeClass<Microsoft::WRL::RuntimeClassFlags<Microsoft::WRL::ClassicCom>, IStream> {
public:
    explicit MemoryStream(std::vector<std::uint8_t> bytes) : bytes_(std::move(bytes)) {}

    HRESULT STDMETHODCALLTYPE Read(void* dest, ULONG size, ULONG* read) override
    {
        if (read != nullptr) {
            *read = 0;
        }
        if (dest == nullptr) {
            return STG_E_INVALIDPOINTER;
        }
        if (pos_ >= bytes_.size()) {
            return S_FALSE;
        }
        ULONG got = static_cast<ULONG>(std::min<std::size_t>(size, bytes_.size() - pos_));
        memcpy(dest, bytes_.data() + pos_, got);
        pos_ += got;
        if (read != nullptr) {
            *read = got;
        }
        return got == size ? S_OK : S_FALSE;
    }

    HRESULT STDMETHODCALLTYPE Write(const void*, ULONG, ULONG*) override { return STG_E_ACCESSDENIED; }

    HRESULT STDMETHODCALLTYPE Seek(LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER* newPos) override
    {
        std::int64_t base = 0;
        if (origin == STREAM_SEEK_CUR) {
            base = static_cast<std::int64_t>(pos_);
        } else if (origin == STREAM_SEEK_END) {
            base = static_cast<std::int64_t>(bytes_.size());
        } else if (origin != STREAM_SEEK_SET) {
            return STG_E_INVALIDFUNCTION;
        }
        std::int64_t next = base + move.QuadPart;
        if (next < 0) {
            return STG_E_INVALIDFUNCTION;
        }
        pos_ = static_cast<std::size_t>(next);
        if (newPos != nullptr) {
            newPos->QuadPart = pos_;
        }
        return S_OK;
    }

    HRESULT STDMETHODCALLTYPE SetSize(ULARGE_INTEGER) override { return STG_E_ACCESSDENIED; }
    HRESULT STDMETHODCALLTYPE CopyTo(IStream*, ULARGE_INTEGER, ULARGE_INTEGER*, ULARGE_INTEGER*) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Commit(DWORD) override { return S_OK; }
    HRESULT STDMETHODCALLTYPE Revert() override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE LockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE UnlockRegion(ULARGE_INTEGER, ULARGE_INTEGER, DWORD) override { return E_NOTIMPL; }
    HRESULT STDMETHODCALLTYPE Stat(STATSTG* stat, DWORD) override
    {
        if (stat == nullptr) {
            return E_POINTER;
        }
        memset(stat, 0, sizeof(*stat));
        stat->type = STGTY_STREAM;
        stat->cbSize.QuadPart = bytes_.size();
        return S_OK;
    }
    HRESULT STDMETHODCALLTYPE Clone(IStream** out) override
    {
        if (out == nullptr) {
            return E_POINTER;
        }
        auto copy = Microsoft::WRL::Make<MemoryStream>(bytes_);
        if (copy == nullptr) {
            return E_OUTOFMEMORY;
        }
        copy->pos_ = pos_;
        return copy.CopyTo(out);
    }

private:
    std::vector<std::uint8_t> bytes_;
    std::size_t pos_ = 0;
};

class ShellArchive : public arch::Archive {
public:
    std::unique_ptr<arch::Archive> Clone() const override
    {
        auto copy = std::make_unique<ShellArchive>();
        copy->inner_ = inner_;
        return copy;
    }

    HRESULT Open(const std::wstring& path) override { return inner_.Open(path); }
    HRESULT Reload() override { return inner_.Open(inner_.path); }
    const std::wstring& Path() const override { return inner_.path; }
    arch::FileStamp Stamp() const override
    {
        bool ok = false;
        return arch::StatFile(inner_.path, ok);
    }
    bool CanWrite() const override { return false; }
    bool Encode(std::wstring_view text, std::string& stored) const override { return hpi::EncodeLatin1(text, stored); }
    std::string Normalize(std::string_view stored) const override { return hpi::NormalizeKey(stored); }
    std::wstring Decode(std::string_view stored) const override { return hpi::DecodeLatin1(stored); }

    std::vector<arch::Child> List(std::string_view prefixKey) const override
    {
        std::vector<arch::Child> children;
        const std::string prefix(prefixKey);
        for (const hpi::Node& node : inner_.nodes) {
            std::string rest;
            if (prefix.empty()) {
                rest = node.key;
            } else if (node.key.size() > prefix.size() && node.key.compare(0, prefix.size(), prefix) == 0 &&
                       node.key[prefix.size()] == '\\') {
                rest = node.key.substr(prefix.size() + 1);
            } else {
                continue;
            }
            if (rest.empty()) {
                continue;
            }
            std::size_t slash = rest.find('\\');
            std::string leafKey = slash == std::string::npos ? rest : rest.substr(0, slash);
            bool isDir = slash != std::string::npos || node.isDirectory;
            bool seen = false;
            for (const arch::Child& child : children) {
                if (child.leafKey == leafKey && child.isDirectory == isDir) {
                    seen = true;
                    break;
                }
            }
            if (seen) {
                continue;
            }
            arch::Child child;
            child.leafKey = leafKey;
            child.leaf = LeafDisplay(node.displayPath, prefix);
            if (child.leaf.empty()) {
                child.leaf = hpi::DecodeLatin1(leafKey);
            }
            child.isDirectory = isDir;
            if (!isDir) {
                child.size = node.size;
            }
            children.push_back(std::move(child));
        }
        return children;
    }

    std::size_t FindKey(std::string_view key) const override
    {
        for (std::size_t i = 0; i < inner_.nodes.size(); ++i) {
            if (!inner_.nodes[i].isDirectory && inner_.nodes[i].key == key) {
                return i;
            }
        }
        return arch::npos;
    }

    bool TrySize(std::string_view key, std::uint64_t& size) const override
    {
        const hpi::Node* node = inner_.Find(std::string(key), false);
        if (node == nullptr) {
            return false;
        }
        size = node->size;
        return true;
    }

    bool HasPrefix(std::string_view key) const override
    {
        const std::string prefix(key);
        const std::string nested = prefix + "\\";
        for (const hpi::Node& node : inner_.nodes) {
            if (node.key == prefix || node.key.starts_with(nested)) {
                return true;
            }
        }
        return false;
    }

    std::vector<arch::StoredFile> FilesUnder(std::string_view folderKey) const override
    {
        std::vector<arch::StoredFile> files;
        const std::string prefix = std::string(folderKey) + "\\";
        for (const hpi::Node& node : inner_.nodes) {
            if (node.isDirectory || !node.key.starts_with(prefix)) {
                continue;
            }
            arch::StoredFile file;
            file.key = node.key;
            std::wstring relative = node.displayPath;
            std::size_t cut = relative.find(L'\\');
            std::size_t depth = std::count(folderKey.begin(), folderKey.end(), '\\') + (folderKey.empty() ? 0 : 1);
            for (std::size_t i = 0; i < depth && cut != std::wstring::npos; ++i) {
                relative.erase(0, cut + 1);
                cut = relative.find(L'\\');
            }
            file.relativeDisplay = relative;
            file.size = node.size;
            files.push_back(std::move(file));
        }
        return files;
    }

    HRESULT OpenStream(std::string_view key, REFIID riid, void** ppv) const override
    {
        const hpi::Node* node = inner_.Find(std::string(key), false);
        if (node == nullptr) {
            return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
        }
        std::vector<std::uint8_t> bytes;
        HRESULT hr = inner_.ReadFile(*node, bytes);
        if (FAILED(hr)) {
            return hr;
        }
        auto stream = Microsoft::WRL::Make<MemoryStream>(std::move(bytes));
        if (stream == nullptr) {
            return E_OUTOFMEMORY;
        }
        return stream.CopyTo(riid, ppv);
    }

    HRESULT ExtractEntryTo(std::string_view key, const std::wstring& destFile) const override
    {
        const hpi::Node* node = inner_.Find(std::string(key), false);
        if (node == nullptr) {
            return HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
        }
        std::vector<std::uint8_t> bytes;
        HRESULT hr = inner_.ReadFile(*node, bytes);
        if (FAILED(hr)) {
            return hr;
        }
        std::size_t slash = destFile.find_last_of(L"\\/");
        if (slash != std::wstring::npos) {
            for (std::size_t i = 0; i < destFile.size(); ++i) {
                if (destFile[i] == L'\\' || destFile[i] == L'/') {
                    CreateDirectoryW(destFile.substr(0, i).c_str(), nullptr);
                }
            }
        }
        HANDLE file = CreateFileW(destFile.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file == INVALID_HANDLE_VALUE) {
            return HRESULT_FROM_WIN32(GetLastError());
        }
        DWORD wrote = 0;
        BOOL ok = bytes.empty() || WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &wrote, nullptr);
        CloseHandle(file);
        if (!ok || wrote != bytes.size()) {
            DeleteFileW(destFile.c_str());
            return HRESULT_FROM_WIN32(GetLastError());
        }
        return S_OK;
    }

    HRESULT ExtractTree(const std::string& prefixKey, const std::wstring& destDir) override
    {
        bool any = false;
        for (const hpi::Node& node : inner_.nodes) {
            if (node.isDirectory) {
                continue;
            }
            if (!prefixKey.empty() && node.key != prefixKey && !node.key.starts_with(prefixKey + "\\")) {
                continue;
            }
            std::wstring relative = node.displayPath;
            if (!prefixKey.empty() && node.key != prefixKey) {
                std::size_t depth = static_cast<std::size_t>(std::count(prefixKey.begin(), prefixKey.end(), '\\') + 1);
                for (std::size_t i = 0; i < depth; ++i) {
                    std::size_t slash = relative.find(L'\\');
                    if (slash == std::wstring::npos) {
                        break;
                    }
                    relative.erase(0, slash + 1);
                }
            } else if (node.key == prefixKey) {
                std::size_t slash = relative.find_last_of(L'\\');
                relative = slash == std::wstring::npos ? relative : relative.substr(slash + 1);
            }
            if (!arch::IsSafeRelative(relative)) {
                return HRESULT_FROM_WIN32(ERROR_INVALID_NAME);
            }
            HRESULT hr = ExtractEntryTo(node.key, destDir + L"\\" + relative);
            if (FAILED(hr)) {
                return hr;
            }
            any = true;
        }
        return any ? S_OK : HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND);
    }

    HRESULT AddFiles(const std::wstring&, const std::vector<arch::IncomingFile>&, arch::ConflictFn, void*, arch::WriteReport&) override
    {
        return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
    }
    HRESULT DeleteKeys(const std::vector<std::string>&) override { return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED); }
    HRESULT RenameLeaf(const std::string&, const std::wstring&, const std::wstring&, bool) override
    {
        return HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED);
    }
    int CountConflicts(const std::wstring&, const std::vector<arch::IncomingFile>&) const override { return 0; }

private:
    static std::wstring LeafDisplay(const std::wstring& displayPath, const std::string& prefix)
    {
        int skip = 0;
        for (char ch : prefix) {
            if (ch == '\\') {
                ++skip;
            }
        }
        if (!prefix.empty()) {
            ++skip;
        }
        std::size_t start = 0;
        for (int i = 0; i < skip; ++i) {
            std::size_t slash = displayPath.find(L'\\', start);
            if (slash == std::wstring::npos) {
                return L"";
            }
            start = slash + 1;
        }
        std::size_t slash = displayPath.find(L'\\', start);
        return displayPath.substr(start, slash == std::wstring::npos ? std::wstring::npos : slash - start);
    }

    hpi::Archive inner_;
};

} // namespace

std::unique_ptr<arch::Archive> CreateHpiArchive()
{
    return std::make_unique<ShellArchive>();
}
