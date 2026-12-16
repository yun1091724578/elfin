# Use a short, private directory under the runner profile. An inherited explicit
# medium integrity label prevents low-integrity AppContainer writes.
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:LOCALAPPDATA ("e-" + [guid]::NewGuid().ToString("N").Substring(0,12))
$temp = New-Item -ItemType Directory -Path (Join-Path $base 'Temp') -Force
icacls.exe $temp.FullName
@("TEMP=$($temp.FullName)", "TMP=$($temp.FullName)", "LOCALAPPDATA=$base") |
    Out-File -LiteralPath $env:GITHUB_ENV -Encoding utf8 -Append

# Prevent Git's Unix hard-link utility from shadowing the MSVC linker.
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
& "$vs\Common7\Tools\Launch-VsDevShell.ps1" -Arch amd64 -HostArch amd64 -SkipAutomaticLocation
$bin = (Get-Command link.exe -CommandType Application | Select-Object -First 1).Source
if (!$bin.StartsWith("$vs\VC\", [StringComparison]::OrdinalIgnoreCase) -or !$env:LIB) {
    throw "Missing MSVC linker or library search path"
}
Split-Path -Parent $bin | Out-File -LiteralPath $env:GITHUB_PATH -Encoding utf8 -Append
"LIB=$env:LIB" | Out-File -LiteralPath $env:GITHUB_ENV -Encoding utf8 -Append

# Windows Server runners omit the Windows 10/11 desktop ALL APPLICATION PACKAGES
# (S-1-15-2-1) ACEs on \Device\Null (RW) and \Device\MountPointManager (FX),
# causing external Git and Cargo subprocesses inside AppContainer to fail with
# ERROR_ACCESS_DENIED on NUL and GetFinalPathNameByHandleW(VOLUME_NAME_DOS).
# Restore desktop parity on this ephemeral CI runner only (never in production).
Add-Type -TypeDefinition @"
using System;
using System.Runtime.InteropServices;

public static class CiDeviceAcl {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct TRUSTEE_W {
        public IntPtr pMultipleTrustee;
        public int MultipleTrusteeOperation;
        public int TrusteeForm;
        public int TrusteeType;
        public IntPtr ptstrName;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct EXPLICIT_ACCESS_W {
        public uint grfAccessPermissions;
        public int grfAccessMode;
        public uint grfInheritance;
        public TRUSTEE_W Trustee;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr CreateFileW(string name, uint access, uint share, IntPtr sa, uint disp, uint flags, IntPtr tmpl);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr h);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr LocalFree(IntPtr hMem);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint GetSecurityInfo(IntPtr handle, int objType, uint secInfo,
        out IntPtr owner, out IntPtr group, out IntPtr dacl, out IntPtr sacl, out IntPtr sd);

    [DllImport("advapi32.dll", SetLastError = true)]
    static extern uint SetSecurityInfo(IntPtr handle, int objType, uint secInfo,
        IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertSecurityDescriptorToStringSecurityDescriptorW(
        IntPtr sd, uint rev, uint secInfo, out IntPtr sddl, out uint len);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool ConvertStringSidToSidW(string stringSid, out IntPtr sid);

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint SetEntriesInAclW(uint count, ref EXPLICIT_ACCESS_W ea, IntPtr oldAcl, out IntPtr newAcl);

    static string ToSddl(IntPtr sd) {
        IntPtr sddlPtr;
        uint len;
        if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(sd, 1, 4, out sddlPtr, out len))
            throw new Exception("ConvertSecurityDescriptorToStringSecurityDescriptorW failed: " + Marshal.GetLastWin32Error());
        try { return Marshal.PtrToStringUni(sddlPtr); } finally { LocalFree(sddlPtr); }
    }

    static string ReadSddl(IntPtr h) {
        IntPtr o, g, dacl, sacl, sd;
        uint st = GetSecurityInfo(h, 1, 4, out o, out g, out dacl, out sacl, out sd);
        if (st != 0) throw new Exception("GetSecurityInfo failed: " + st);
        try { return ToSddl(sd); } finally { LocalFree(sd); }
    }

    public static string EnsureAllAppPackagesAccess(string devicePath, uint mask) {
        IntPtr hr = CreateFileW(devicePath, 0x00020000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (hr == new IntPtr(-1)) throw new Exception("CreateFileW(" + devicePath + ", READ_CONTROL) failed: " + Marshal.GetLastWin32Error());
        string before;
        try { before = ReadSddl(hr); } finally { CloseHandle(hr); }
        if (before.Contains(";;;AC)") || before.Contains(";;;S-1-15-2-1)")) {
            return "unchanged: " + before;
        }

        IntPtr h = CreateFileW(devicePath, 0x00060000, 3, IntPtr.Zero, 3, 0, IntPtr.Zero);
        if (h == new IntPtr(-1)) throw new Exception("CreateFileW(" + devicePath + ", WRITE_DAC) failed: " + Marshal.GetLastWin32Error());
        try {
            IntPtr o, g, dacl, sacl, sd;
            uint st = GetSecurityInfo(h, 1, 4, out o, out g, out dacl, out sacl, out sd);
            if (st != 0) throw new Exception("GetSecurityInfo failed: " + st);
            try {
                IntPtr sid;
                if (!ConvertStringSidToSidW("S-1-15-2-1", out sid))
                    throw new Exception("ConvertStringSidToSidW failed: " + Marshal.GetLastWin32Error());
                try {
                    var ea = new EXPLICIT_ACCESS_W {
                        grfAccessPermissions = mask,
                        grfAccessMode = 1, // GRANT_ACCESS
                        grfInheritance = 0,
                        Trustee = new TRUSTEE_W {
                            TrusteeForm = 0, // TRUSTEE_IS_SID
                            TrusteeType = 0,
                            ptstrName = sid
                        }
                    };
                    IntPtr newDacl;
                    st = SetEntriesInAclW(1, ref ea, dacl, out newDacl);
                    if (st != 0) throw new Exception("SetEntriesInAclW failed: " + st);
                    try {
                        st = SetSecurityInfo(h, 1, 4, IntPtr.Zero, IntPtr.Zero, newDacl, IntPtr.Zero);
                        if (st != 0) throw new Exception("SetSecurityInfo failed: " + st);
                    } finally { LocalFree(newDacl); }
                } finally { LocalFree(sid); }
                return "updated: " + before + " -> " + ReadSddl(h);
            } finally { LocalFree(sd); }
        } finally { CloseHandle(h); }
    }
}
"@
Write-Host "NUL device DACL: $([CiDeviceAcl]::EnsureAllAppPackagesAccess('\\.\NUL', 0x0012019f))"
Write-Host "MountPointManager DACL: $([CiDeviceAcl]::EnsureAllAppPackagesAccess('\\.\MountPointManager', 0x001200a0))"
