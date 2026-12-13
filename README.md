# HPI compressed-folder shell extension

`iihpiflr.dll` is a native x64 Explorer shell extension. Double-click a Total Annihilation `.hpi`, `.ufo`, `.ccx`, or `.gp3` archive and Explorer opens it as a folder, including virtual subfolders. Files can be copied out and opened, though the archive is read-only; nothing inside it can be added, replaced, deleted, or renamed.

The Explorer plumbing comes from the [`iiFolder`](https://github.com/btigi/iiFolder) git submodule, checked out at `src\iifolder`. `iihpiflr` keeps the HPI format and this read-only host. 

## Limits

- The archive cannot be modified from Explorer.
- x64 Explorer only. 32-bit file dialogs cannot browse inside these archives.

## Build

`src\iifolder` is a git submodule of https://github.com/btigi/iiFolder. After a clone, run `git submodule update --init` from this folder before building.

From this folder, with Visual Studio 18 (toolset v145):

```powershell
$msbuild = & "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe" -latest -requires Microsoft.Component.MSBuild -find MSBuild\**\Bin\MSBuild.exe | Select-Object -First 1
& $msbuild src\iihpiflr.sln /p:Configuration=Release /p:Platform=x64
```

## Install

1. Copy `src\bin\x64\Release\iihpiflr.dll` to a permanent directory; Explorer keeps the DLL loaded from the registered path, so registering the build output locks it against the next rebuild.

2. Register the x64 DLL with the 64-bit `regsvr32`.
A normal prompt registers the extension for your user, an elevated prompt registers the extension for all users.

```bat
C:\Windows\System32\regsvr32.exe "C:\path\to\iihpiflr.dll"
```

3. Restart Explorer (Task Manager → Windows Explorer → Restart), or sign out and back in.

Note: Windows can ignore file association registration via the protected UserChoice key. If this occurs, use Settings → Apps → Default apps → Choose defaults by file type, or use Open with and choose Always, setting the application to **HPI Archive**.

## Uninstall

```bat
C:\Windows\System32\regsvr32.exe /u "C:\path\to\iihpiflr.dll"
```

Restart Explorer afterward.

## Notes

The repository also contains `ta-text-preview.reg` and `ta-text-preview-undo.reg`. The registration file can be used to register text based Total Annhilation formats (FBI, GUI, OTA, TDF) with Windows, so the Windows Explorer preview area shows the contents. The unregistration file can be used to undo this process.

## Licencing

iihpiflr is licensed under the MIT license. Full licence details are available in LICENCE.md