#include "HpiStore.cpp"

#include "HpiGuids.h"
#include "Host.h"
#include "ModuleApi.h"

namespace {

const wchar_t* kExtensions[] = {L".hpi", L".ufo", L".ccx", L".gp3", nullptr};

void InstallHost()
{
    arch::HostSpec spec;
    spec.folderClsid = &CLSID_HpiFolder;
    spec.handlerClsid = &CLSID_HpiFileExt;
    spec.extensions = kExtensions;
    spec.progId = L"HpiArchive";
    spec.friendlyName = L"HPI Archive";
    spec.menuHandlerKey = L"HpiExtract";
    spec.canWrite = false;
    spec.nameTooLong = L"That name does not fit in an HPI path.";
    spec.invalidName = L"That name is not valid in an HPI archive.";
    spec.skipMessage = L"Some files were not added.";
    spec.create = CreateHpiArchive;
    arch::SetHost(spec);
}

struct HostInit {
    HostInit() { InstallHost(); }
};

HostInit g_hostInit;

} // namespace

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID)
{
    if (reason == DLL_PROCESS_ATTACH) {
        InstallHost();
        arch::OnAttach(module);
    }
    return TRUE;
}

STDAPI DllGetClassObject(REFCLSID clsid, REFIID riid, void** ppv)
{
    return arch::GetClassObject(clsid, riid, ppv);
}

STDAPI DllCanUnloadNow()
{
    return arch::CanUnloadNow();
}

STDAPI DllRegisterServer()
{
    return arch::RegisterServer();
}

STDAPI DllUnregisterServer()
{
    return arch::UnregisterServer();
}
