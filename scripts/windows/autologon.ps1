# Run once by SetupComplete.cmd, as SYSTEM, in an image built with
# AUTOLOGON=1: Winlogon logs Administrator on at every boot. The password is
# the LSA secret DefaultPassword, never the registry value of that name,
# which is plain text any authenticated user can read. build-media.sh puts
# the image's Administrator password in place of the marker below.
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class LsaSecret {
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct UnicodeString {
        public ushort Length;
        public ushort MaximumLength;
        public string Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ObjectAttributes {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    const uint POLICY_CREATE_SECRET = 0x20;

    [DllImport("advapi32.dll")]
    static extern uint LsaOpenPolicy(IntPtr system, ref ObjectAttributes attributes, uint access, out IntPtr policy);
    [DllImport("advapi32.dll")]
    static extern uint LsaStorePrivateData(IntPtr policy, ref UnicodeString name, ref UnicodeString data);
    [DllImport("advapi32.dll")]
    static extern uint LsaClose(IntPtr policy);
    [DllImport("advapi32.dll")]
    static extern int LsaNtStatusToWinError(uint status);

    static UnicodeString Of(string text) {
        var s = new UnicodeString();
        s.Buffer = text;
        s.Length = (ushort)(text.Length * 2);
        s.MaximumLength = (ushort)(text.Length * 2 + 2);
        return s;
    }

    public static void Store(string name, string data) {
        var attributes = new ObjectAttributes();
        IntPtr policy;
        uint status = LsaOpenPolicy(IntPtr.Zero, ref attributes, POLICY_CREATE_SECRET, out policy);
        if (status != 0) throw new Win32Exception(LsaNtStatusToWinError(status));
        try {
            var n = Of(name);
            var d = Of(data);
            status = LsaStorePrivateData(policy, ref n, ref d);
            if (status != 0) throw new Win32Exception(LsaNtStatusToWinError(status));
        } finally {
            LsaClose(policy);
        }
    }
}
'@
[LsaSecret]::Store('DefaultPassword', '@ADMIN_PASSWORD@')
$winlogon = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty $winlogon AutoAdminLogon '1'
Set-ItemProperty $winlogon DefaultUserName 'Administrator'
Set-ItemProperty $winlogon DefaultDomainName $env:COMPUTERNAME
Remove-ItemProperty $winlogon DefaultPassword, AutoLogonCount -ErrorAction SilentlyContinue
