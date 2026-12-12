#include "HpiArchive.h"
#include "HpiGuids.h"
#include "Pidl.h"

#include <objbase.h>
#include <shlobj.h>
#include <stdint.h>
#include <stdio.h>
#include <wrl/client.h>

#include <string>
#include <vector>

namespace {

int g_failed = 0;

void Check(bool condition, const char* text)
{
    if (!condition) {
        printf("FAIL %s\n", text);
        ++g_failed;
    }
    fflush(stdout);
}

void U32(std::vector<std::uint8_t>& out, std::uint32_t value)
{
    out.push_back(static_cast<std::uint8_t>(value));
    out.push_back(static_cast<std::uint8_t>(value >> 8));
    out.push_back(static_cast<std::uint8_t>(value >> 16));
    out.push_back(static_cast<std::uint8_t>(value >> 24));
}

void PatchU32(std::vector<std::uint8_t>& out, std::size_t at, std::uint32_t value)
{
    out[at] = static_cast<std::uint8_t>(value);
    out[at + 1] = static_cast<std::uint8_t>(value >> 8);
    out[at + 2] = static_cast<std::uint8_t>(value >> 16);
    out[at + 3] = static_cast<std::uint8_t>(value >> 24);
}

void Xor(std::vector<std::uint8_t>& file, std::size_t at, std::size_t size, std::uint8_t key)
{
    for (std::size_t i = 0; i < size; ++i) {
        file[at + i] = static_cast<std::uint8_t>(file[at + i] ^ static_cast<std::uint8_t>(static_cast<std::uint8_t>(at + i) ^ key));
    }
}

std::wstring TempPath(const wchar_t* name)
{
    wchar_t temp[MAX_PATH] = {};
    GetTempPathW(MAX_PATH, temp);
    return std::wstring(temp) + name;
}

void WriteFileBytes(const std::wstring& path, const std::vector<std::uint8_t>& bytes)
{
    HANDLE file = CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    DWORD wrote = 0;
    WriteFile(file, bytes.data(), static_cast<DWORD>(bytes.size()), &wrote, nullptr);
    CloseHandle(file);
}

std::vector<std::uint8_t> StoredV1(std::uint32_t decryptKey)
{
    std::vector<std::uint8_t> file(0x14, 0);
    PatchU32(file, 0, 0x49504148);
    PatchU32(file, 4, 0x00010000);
    PatchU32(file, 12, decryptKey);
    PatchU32(file, 16, 0x14);

    const std::uint32_t root = 0x14;
    const std::uint32_t entries = 0x1C;
    const std::uint32_t fileRec = 0x25;
    const std::uint32_t name = 0x2E;
    while (file.size() < name) {
        file.push_back(0);
    }
    PatchU32(file, root, 1);
    PatchU32(file, root + 4, entries);
    PatchU32(file, entries, name);
    PatchU32(file, entries + 4, fileRec);
    file[entries + 8] = 0;
    const char* text = "hi.txt";
    for (const char* p = text; *p != 0; ++p) {
        file.push_back(static_cast<std::uint8_t>(*p));
    }
    file.push_back(0);
    const std::uint32_t data = static_cast<std::uint32_t>(file.size());
    PatchU32(file, fileRec, data);
    PatchU32(file, fileRec + 4, 5);
    file[fileRec + 8] = 0;
    PatchU32(file, 8, static_cast<std::uint32_t>(file.size()));
    const char* payload = "hello";
    for (const char* p = payload; *p != 0; ++p) {
        file.push_back(static_cast<std::uint8_t>(*p));
    }
    std::uint8_t derived = static_cast<std::uint8_t>((decryptKey << 2) | (decryptKey >> 6));
    if (derived != 0 && derived != 0xFF) {
        Xor(file, 0x14, data - 0x14, derived);
        Xor(file, data, 5, derived);
    }
    return file;
}

std::vector<std::uint8_t> SqshChunk(std::uint8_t method, std::uint32_t plainSize, const std::vector<std::uint8_t>& payload)
{
    std::uint32_t sum = 0;
    for (std::uint8_t byte : payload) {
        sum += byte;
    }
    std::vector<std::uint8_t> chunk;
    U32(chunk, 0x48535153);
    chunk.push_back(2);
    chunk.push_back(method);
    chunk.push_back(0);
    U32(chunk, static_cast<std::uint32_t>(payload.size()));
    U32(chunk, plainSize);
    U32(chunk, sum);
    chunk.insert(chunk.end(), payload.begin(), payload.end());
    return chunk;
}

std::vector<std::uint8_t> CompressedV1(std::uint8_t method, std::uint32_t plainSize, const std::vector<std::uint8_t>& payload)
{
    std::vector<std::uint8_t> chunk = SqshChunk(method, plainSize, payload);
    std::vector<std::uint8_t> file = StoredV1(0);
    std::uint32_t directoryEnd = 0;
    directoryEnd |= file[8];
    directoryEnd |= static_cast<std::uint32_t>(file[9]) << 8;
    directoryEnd |= static_cast<std::uint32_t>(file[10]) << 16;
    directoryEnd |= static_cast<std::uint32_t>(file[11]) << 24;
    file.resize(directoryEnd);
    file[0x25 + 8] = method;
    PatchU32(file, 0x25, static_cast<std::uint32_t>(file.size()));
    PatchU32(file, 0x25 + 4, plainSize);
    U32(file, static_cast<std::uint32_t>(chunk.size()));
    file.insert(file.end(), chunk.begin(), chunk.end());
    return file;
}

std::vector<std::uint8_t> Version2()
{
    std::vector<std::uint8_t> dir(64, 0);
    PatchU32(dir, 4, 20);
    PatchU32(dir, 8, 1);
    PatchU32(dir, 20, 1);
    PatchU32(dir, 20 + 12, 40);
    PatchU32(dir, 20 + 16, 1);
    PatchU32(dir, 40, 6);
    PatchU32(dir, 40 + 8, 2);
    std::vector<std::uint8_t> names = {0, 'd', 'a', 't', 'a', 0, 'a', '.', 't', 'x', 't', 0};
    std::vector<std::uint8_t> file(32, 0);
    PatchU32(file, 0, 0x49504148);
    PatchU32(file, 4, 0x00020000);
    PatchU32(file, 8, 32);
    PatchU32(file, 12, static_cast<std::uint32_t>(dir.size()));
    PatchU32(file, 16, 32 + static_cast<std::uint32_t>(dir.size()));
    PatchU32(file, 20, static_cast<std::uint32_t>(names.size()));
    std::uint32_t data = 32 + static_cast<std::uint32_t>(dir.size() + names.size());
    PatchU32(dir, 40 + 4, data);
    PatchU32(file, 24, data);
    file.insert(file.end(), dir.begin(), dir.end());
    file.insert(file.end(), names.begin(), names.end());
    while (file.size() < data) {
        file.push_back(0);
    }
    file.push_back('o');
    file.push_back('k');
    return file;
}

const hpi::Node* FileNamed(const hpi::Archive& archive, const std::string& key)
{
    return archive.Find(key, false);
}

void TestStored()
{
    std::wstring path = TempPath(L"hpi-stored.hpi");
    WriteFileBytes(path, StoredV1(0));
    hpi::Archive archive;
    Check(SUCCEEDED(archive.Open(path)), "open stored");
    const hpi::Node* node = FileNamed(archive, "hi.txt");
    Check(node != nullptr && node->size == 5, "stored entry");
    std::vector<std::uint8_t> bytes;
    Check(node != nullptr && SUCCEEDED(archive.ReadFile(*node, bytes)), "read stored");
    Check(bytes.size() == 5 && bytes[0] == 'h' && bytes[4] == 'o', "stored bytes");
    DeleteFileW(path.c_str());
}

void TestEncrypted()
{
    std::wstring path = TempPath(L"hpi-crypt.hpi");
    WriteFileBytes(path, StoredV1(0x7D));
    hpi::Archive archive;
    Check(SUCCEEDED(archive.Open(path)), "open encrypted");
    const hpi::Node* node = FileNamed(archive, "hi.txt");
    std::vector<std::uint8_t> bytes;
    Check(node != nullptr && SUCCEEDED(archive.ReadFile(*node, bytes)), "read encrypted");
    Check(std::string(bytes.begin(), bytes.end()) == "hello", "encrypted bytes");
    DeleteFileW(path.c_str());
}

void TestLz77()
{
    std::wstring path = TempPath(L"hpi-lz77.hpi");
    WriteFileBytes(path, CompressedV1(1, 2, {0x04, 'h', 'i', 0x00, 0x00}));
    hpi::Archive archive;
    Check(SUCCEEDED(archive.Open(path)), "open lz77");
    const hpi::Node* node = FileNamed(archive, "hi.txt");
    std::vector<std::uint8_t> bytes;
    Check(node != nullptr && SUCCEEDED(archive.ReadFile(*node, bytes)), "read lz77");
    Check(std::string(bytes.begin(), bytes.end()) == "hi", "lz77 bytes");
    DeleteFileW(path.c_str());
}

void TestZlib()
{
    std::wstring path = TempPath(L"hpi-zlib.hpi");
    WriteFileBytes(path, CompressedV1(2, 2, {0x78, 0x01, 0x01, 0x02, 0x00, 0xfd, 0xff, 'h', 'i'}));
    hpi::Archive archive;
    Check(SUCCEEDED(archive.Open(path)), "open zlib");
    const hpi::Node* node = FileNamed(archive, "hi.txt");
    std::vector<std::uint8_t> bytes;
    Check(node != nullptr && SUCCEEDED(archive.ReadFile(*node, bytes)), "read zlib");
    Check(std::string(bytes.begin(), bytes.end()) == "hi", "zlib bytes");
    DeleteFileW(path.c_str());
}

void TestVersion2()
{
    std::wstring path = TempPath(L"hpi-v2.hpi");
    WriteFileBytes(path, Version2());
    hpi::Archive archive;
    Check(SUCCEEDED(archive.Open(path)), "open v2");
    Check(archive.Find("data", true) != nullptr, "v2 directory");
    const hpi::Node* node = FileNamed(archive, "data\\a.txt");
    std::vector<std::uint8_t> bytes;
    Check(node != nullptr && SUCCEEDED(archive.ReadFile(*node, bytes)), "read v2");
    Check(std::string(bytes.begin(), bytes.end()) == "ok", "v2 bytes");
    DeleteFileW(path.c_str());
}

void TestShell()
{
    wchar_t exe[MAX_PATH] = {};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    wchar_t* slash = wcsrchr(exe, L'\\');
    Check(slash != nullptr, "exe path");
    if (slash == nullptr) {
        return;
    }
    *(slash + 1) = 0;
    wcscat_s(exe, L"iihpiflr.dll");
    HMODULE dll = LoadLibraryW(exe);
    Check(dll != nullptr, "load iihpiflr");
    if (dll == nullptr) {
        return;
    }
    using GetClassFn = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, void**);
    auto getClass = reinterpret_cast<GetClassFn>(GetProcAddress(dll, "DllGetClassObject"));
    Check(getClass != nullptr, "class object");
    std::wstring path = TempPath(L"hpi-shell.hpi");
    WriteFileBytes(path, StoredV1(0));
    HRESULT coHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    Microsoft::WRL::ComPtr<IClassFactory> factory;
    Microsoft::WRL::ComPtr<IShellFolder> folder;
    Microsoft::WRL::ComPtr<IPersistFolder> persist;
    if (getClass != nullptr) {
        Check(SUCCEEDED(getClass(CLSID_HpiFolder, IID_PPV_ARGS(&factory))), "factory");
    }
    if (factory != nullptr) {
        Check(SUCCEEDED(factory->CreateInstance(nullptr, IID_PPV_ARGS(&folder))), "folder");
    }
    PIDLIST_ABSOLUTE pidl = nullptr;
    if (folder != nullptr && SUCCEEDED(folder.As(&persist))) {
        SFGAOF attrs = 0;
        Check(SUCCEEDED(SHParseDisplayName(path.c_str(), nullptr, &pidl, 0, &attrs)), "pidl");
        if (pidl != nullptr) {
            Check(SUCCEEDED(persist->Initialize(pidl)), "initialize");
        }
    }
    Microsoft::WRL::ComPtr<IEnumIDList> enumerator;
    if (folder != nullptr) {
        Check(SUCCEEDED(folder->EnumObjects(nullptr, SHCONTF_FOLDERS | SHCONTF_NONFOLDERS, &enumerator)), "enum");
    }
    int count = 0;
    if (enumerator != nullptr) {
        PITEMID_CHILD child = nullptr;
        ULONG fetched = 0;
        while (enumerator->Next(1, &child, &fetched) == S_OK && child != nullptr) {
            std::wstring leaf;
            bool isDir = false;
            Check(arch::TryDecode(child, leaf, isDir), "decode");
            Check(!isDir && _wcsicmp(leaf.c_str(), L"hi.txt") == 0, "leaf");
            CoTaskMemFree(child);
            ++count;
        }
    }
    Check(count == 1, "one child");
    CoTaskMemFree(pidl);
    enumerator.Reset();
    persist.Reset();
    folder.Reset();
    factory.Reset();
    if (coHr == S_OK) {
        CoUninitialize();
    }
    FreeLibrary(dll);
    DeleteFileW(path.c_str());
}

} // namespace

int main()
{
    TestStored();
    TestEncrypted();
    TestLz77();
    TestZlib();
    TestVersion2();
    TestShell();
    if (g_failed != 0) {
        printf("%d failed\n", g_failed);
        return 1;
    }
    printf("ok\n");
    return 0;
}
