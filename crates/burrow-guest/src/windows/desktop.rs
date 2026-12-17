//! What a Windows guest shows on its display: no network prompt, no
//! Ctrl+Alt+Del, and the desktop of an image that logs on at boot.
//!
//! Network: every restore or clone reaches the host through another gateway,
//! which Windows identifies as a new network and, on the desktop, asks about
//! with the "allow your PC to be discoverable" flyout. The machine-wide
//! `NewNetworkWindowOff` key turns that wizard off whatever its value, and a
//! network nobody chose a location for stays Public ("Turn off the Network
//! Location wizard", Microsoft Learn, gg252535). Networks already marked
//! Private are set back to Public through the Network List Manager
//! (`INetwork::SetCategory`, `NLM_NETWORK_CATEGORY_PUBLIC`).
//!
//! Ctrl+Alt+Del: `DisableCAD` 1 under `Policies\System` is the "Interactive
//! logon: Do not require CTRL+ALT+DEL" policy, effective without a restart.
//!
//! Logon: the image decides it. Winlogon logs `DefaultUserName` on at boot
//! when `AutoAdminLogon` is "1" ("Configure Windows to automate logon",
//! KB 324737), with the password kept as the LSA secret `DefaultPassword`
//! (`LsaStorePrivateData`, "Protecting the Automatic Logon Password"). The
//! agent only keeps that logon working: the domain follows the machine's
//! new name, and a new password for the logon user replaces the secret.

const SHELL: &str = "explorer.exe";

/// Whether an `AutoAdminLogon` value turns automatic logon on.
pub fn is_on(auto_admin_logon: Option<&str>) -> bool {
    auto_admin_logon.map(str::trim) == Some("1")
}

/// Whether a new password for `user` is the one Winlogon logs on with.
pub fn is_logon_user(
    auto_admin_logon: Option<&str>,
    default_user: Option<&str>,
    user: &str,
) -> bool {
    is_on(auto_admin_logon) && default_user.is_some_and(|logon| logon.eq_ignore_ascii_case(user))
}

/// Whether a process name is the desktop shell's.
pub fn is_shell(process: &str) -> bool {
    process.eq_ignore_ascii_case(SHELL)
}

/// An `LSA_UNICODE_STRING`'s `Length` and `MaximumLength` for `units` UTF-16
/// units without a terminator, or `None` past what one can hold.
pub fn lsa_lengths(units: usize) -> Option<(u16, u16)> {
    let length = u16::try_from(units.checked_mul(2)?).ok()?;
    Some((length, length.checked_add(2)?))
}

#[cfg(windows)]
pub use platform::*;

#[cfg(windows)]
mod platform {
    use windows_sys::Win32::Foundation::STATUS_SUCCESS;
    use windows_sys::Win32::Security::Authentication::Identity::{
        LSA_HANDLE, LSA_OBJECT_ATTRIBUTES, LSA_UNICODE_STRING, LsaClose, LsaNtStatusToWinError,
        LsaOpenPolicy, LsaStorePrivateData, POLICY_CREATE_SECRET,
    };
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_OPTION_NON_VOLATILE, RRF_RT_REG_SZ, RegCloseKey,
        RegCreateKeyExW, RegGetValueW,
    };

    use super::*;
    use crate::windows::{machine, win};

    const WINLOGON: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
    const POLICIES_SYSTEM: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System";
    const NEW_NETWORK_WINDOW_OFF: &str =
        r"SYSTEM\CurrentControlSet\Control\Network\NewNetworkWindowOff";
    /// The NetBIOS name the machine boots under next: `SetComputerNameExW`
    /// writes it here, and the running name stays under `ActiveComputerName`.
    const PENDING_NAME: &str = r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName";
    const SECRET: &str = "DefaultPassword";

    /// Readies the display for this handshake, best-effort: each failure is
    /// logged and the rest still done.
    pub fn prepare(is_display_attached: bool) {
        if let Err(err) = create_key(NEW_NETWORK_WINDOW_OFF) {
            tracing::warn!(%err, "could not turn the new network prompt off");
        }
        std::thread::spawn(|| {
            if let Err(err) = make_networks_public() {
                tracing::warn!(%err, "could not make every network public");
            }
        });
        if is_display_attached
            && let Err(err) = machine::set_dword(POLICIES_SYSTEM, "DisableCAD", 1)
        {
            tracing::warn!(%err, "could not drop the Ctrl+Alt+Del requirement");
        }
        // A local account logs on in the domain of the machine's own name,
        // which a sandbox's new name changes.
        if is_autologon()
            && let Some(name) = string(PENDING_NAME, "ComputerName")
            && let Err(err) =
                crate::windows::identity::set_string(WINLOGON, "DefaultDomainName", &name)
        {
            tracing::warn!(%err, "could not follow the new name with automatic logon");
        }
    }

    /// Whether the image logs a user on to the console at boot.
    pub fn is_autologon() -> bool {
        is_on(string(WINLOGON, "AutoAdminLogon").as_deref())
    }

    /// Keeps the secret Winlogon logs on with in step with `user`'s new
    /// password, when `user` is who it logs on.
    pub fn password_changed(user: &str, password: &str) -> anyhow::Result<()> {
        if !is_logon_user(
            string(WINLOGON, "AutoAdminLogon").as_deref(),
            string(WINLOGON, "DefaultUserName").as_deref(),
            user,
        ) {
            return Ok(());
        }
        store_secret(password)
    }

    /// The local security policy, opened for `access`; closed on drop.
    struct Policy(LSA_HANDLE);

    impl Policy {
        fn open(access: u32) -> anyhow::Result<Self> {
            let attributes: LSA_OBJECT_ATTRIBUTES = unsafe { std::mem::zeroed() };
            let mut handle: LSA_HANDLE = 0;
            // SAFETY: zeroed attributes are what the call takes; `handle`
            // receives a handle closed on drop.
            let status =
                unsafe { LsaOpenPolicy(std::ptr::null(), &attributes, access as _, &mut handle) };
            check(status, "opening the local security policy")?;
            Ok(Self(handle))
        }
    }

    impl Drop for Policy {
        fn drop(&mut self) {
            // SAFETY: opened above.
            unsafe { LsaClose(self.0) };
        }
    }

    fn check(status: i32, what: &str) -> anyhow::Result<()> {
        if status == STATUS_SUCCESS {
            return Ok(());
        }
        // SAFETY: a pure lookup.
        let code = unsafe { LsaNtStatusToWinError(status) };
        anyhow::bail!("{what}: {}", std::io::Error::from_raw_os_error(code as i32))
    }

    /// `text`, not NUL-terminated, as an `LSA_UNICODE_STRING` over `buf`.
    fn lsa_string(buf: &mut Vec<u16>, text: &str) -> anyhow::Result<LSA_UNICODE_STRING> {
        *buf = text.encode_utf16().collect();
        let (length, maximum) =
            lsa_lengths(buf.len()).ok_or_else(|| anyhow::anyhow!("too long"))?;
        buf.push(0);
        Ok(LSA_UNICODE_STRING {
            Length: length,
            MaximumLength: maximum,
            Buffer: buf.as_mut_ptr(),
        })
    }

    fn store_secret(password: &str) -> anyhow::Result<()> {
        let policy = Policy::open(POLICY_CREATE_SECRET as u32)?;
        let (mut name_buf, mut data_buf) = (Vec::new(), Vec::new());
        let name = lsa_string(&mut name_buf, SECRET)?;
        let data = lsa_string(&mut data_buf, password)?;
        // SAFETY: both strings point into buffers that outlive the call.
        let status = unsafe { LsaStorePrivateData(policy.0, &name, &data) };
        data_buf.fill(0);
        check(status, "storing the logon secret")
    }

    /// A REG_SZ under HKEY_LOCAL_MACHINE, or `None` when there is none.
    fn string(key: &str, value: &str) -> Option<String> {
        let (key_w, value_w) = (win::wide(key), win::wide(value));
        let mut buf = vec![0u16; 512];
        let mut len = (buf.len() * 2) as u32;
        // SAFETY: `buf` holds `len` bytes; both names are NUL-terminated.
        let rc = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key_w.as_ptr(),
                value_w.as_ptr(),
                RRF_RT_REG_SZ,
                std::ptr::null_mut(),
                buf.as_mut_ptr().cast(),
                &mut len,
            )
        };
        (rc == 0).then(|| win::from_wide(&buf))
    }

    fn create_key(key: &str) -> std::io::Result<()> {
        let key_w = win::wide(key);
        let mut created: HKEY = std::ptr::null_mut();
        // SAFETY: `key_w` is NUL-terminated; the key is closed below.
        let rc = unsafe {
            RegCreateKeyExW(
                HKEY_LOCAL_MACHINE,
                key_w.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                std::ptr::null(),
                &mut created,
                std::ptr::null_mut(),
            )
        };
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc as i32));
        }
        // SAFETY: opened above.
        unsafe { RegCloseKey(created) };
        Ok(())
    }

    /// The console session, when a user is logged on to it.
    fn console_session() -> Option<u32> {
        use windows_sys::Win32::System::RemoteDesktop::{
            WTSFreeMemory, WTSGetActiveConsoleSessionId, WTSQuerySessionInformationW, WTSUserName,
        };
        // SAFETY: no arguments.
        let session = unsafe { WTSGetActiveConsoleSessionId() };
        if session == u32::MAX {
            return None;
        }
        let mut name: *mut u16 = std::ptr::null_mut();
        let mut bytes = 0;
        // SAFETY: the buffer the call allocates is freed below.
        let ok = unsafe {
            WTSQuerySessionInformationW(
                std::ptr::null_mut(),
                session,
                WTSUserName,
                &mut name,
                &mut bytes,
            )
        };
        if ok == 0 {
            return None;
        }
        // SAFETY: a NUL-terminated string from the call, freed once read.
        let user = unsafe { win::from_wide_ptr(name) };
        unsafe { WTSFreeMemory(name.cast()) };
        (!user.is_empty()).then_some(session)
    }

    /// Whether a user's desktop is up on the console: the shell runs in the
    /// session attached to the display.
    pub fn is_desktop_ready() -> bool {
        use windows_sys::Win32::System::RemoteDesktop::{
            WTS_PROCESS_INFOW, WTSEnumerateProcessesW, WTSFreeMemory,
        };
        let Some(session) = console_session() else {
            return false;
        };
        let mut processes: *mut WTS_PROCESS_INFOW = std::ptr::null_mut();
        let mut count = 0;
        // SAFETY: the array the call allocates is freed below.
        if unsafe { WTSEnumerateProcessesW(std::ptr::null_mut(), 0, 1, &mut processes, &mut count) }
            == 0
        {
            return false;
        }
        // SAFETY: `count` entries, valid until freed.
        let found = unsafe { std::slice::from_raw_parts(processes, count as usize) }
            .iter()
            .any(|process| {
                // SAFETY: each name is NUL-terminated.
                process.SessionId == session
                    && is_shell(&unsafe { win::from_wide_ptr(process.pProcessName) })
            });
        // SAFETY: allocated by the enumeration.
        unsafe { WTSFreeMemory(processes.cast()) };
        found
    }

    /// The COM interfaces of the Network List Manager this needs, by vtable
    /// slot after `IDispatch`'s seven (netlistmgr.h).
    mod nlm {
        use windows_sys::core::{GUID, HRESULT};
        pub type Raw = *mut core::ffi::c_void;

        pub const CLSID_NETWORK_LIST_MANAGER: GUID =
            GUID::from_u128(0xdcb00c01_570f_4a9b_8d69_199fdba5723b);
        pub const IID_INETWORK_LIST_MANAGER: GUID =
            GUID::from_u128(0xdcb00000_570f_4a9b_8d69_199fdba5723b);
        pub const NLM_ENUM_NETWORK_ALL: i32 = 3;
        pub const NLM_NETWORK_CATEGORY_PUBLIC: i32 = 0;
        pub const NLM_NETWORK_CATEGORY_PRIVATE: i32 = 1;

        pub type Release = unsafe extern "system" fn(Raw) -> u32;
        pub type GetNetworks = unsafe extern "system" fn(Raw, i32, *mut Raw) -> HRESULT;
        pub type Next = unsafe extern "system" fn(Raw, u32, *mut Raw, *mut u32) -> HRESULT;
        pub type GetCategory = unsafe extern "system" fn(Raw, *mut i32) -> HRESULT;
        pub type SetCategory = unsafe extern "system" fn(Raw, i32) -> HRESULT;

        pub const RELEASE: usize = 2;
        pub const GET_NETWORKS: usize = 7;
        pub const NEXT: usize = 8;
        pub const GET_CATEGORY: usize = 18;
        pub const SET_CATEGORY: usize = 19;

        /// The method in `slot` of `object`'s vtable.
        ///
        /// # Safety
        /// `object` is a live interface whose vtable has a method of type `F`
        /// in `slot`.
        pub unsafe fn method<F: Copy>(object: Raw, slot: usize) -> F {
            // SAFETY: the caller promises the slot's type.
            unsafe {
                let vtable = *(object as *const *const usize);
                std::mem::transmute_copy(&*vtable.add(slot))
            }
        }

        /// Releases `object` when dropped.
        pub struct Owned(pub Raw);

        impl Drop for Owned {
            fn drop(&mut self) {
                // SAFETY: an interface this code holds a reference to.
                unsafe { method::<Release>(self.0, RELEASE)(self.0) };
            }
        }
    }

    /// Sets every Private network Public. A domain network is left alone.
    fn make_networks_public() -> anyhow::Result<()> {
        use windows_sys::Win32::System::Com::{
            CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoUninitialize,
        };
        // SAFETY: this thread's own apartment, left below.
        let hr = unsafe { CoInitializeEx(std::ptr::null(), COINIT_MULTITHREADED as u32) };
        anyhow::ensure!(hr >= 0, "CoInitializeEx: {hr:#x}");
        let result = (|| {
            let mut manager: nlm::Raw = std::ptr::null_mut();
            // SAFETY: `manager` receives a reference released by `Owned`.
            let hr = unsafe {
                CoCreateInstance(
                    &nlm::CLSID_NETWORK_LIST_MANAGER,
                    std::ptr::null_mut(),
                    CLSCTX_ALL,
                    &nlm::IID_INETWORK_LIST_MANAGER,
                    &mut manager,
                )
            };
            anyhow::ensure!(hr >= 0, "creating the network list manager: {hr:#x}");
            let manager = nlm::Owned(manager);
            let mut networks: nlm::Raw = std::ptr::null_mut();
            // SAFETY: slot 7 of INetworkListManager is GetNetworks.
            let hr = unsafe {
                nlm::method::<nlm::GetNetworks>(manager.0, nlm::GET_NETWORKS)(
                    manager.0,
                    nlm::NLM_ENUM_NETWORK_ALL,
                    &mut networks,
                )
            };
            anyhow::ensure!(hr >= 0, "listing networks: {hr:#x}");
            let networks = nlm::Owned(networks);
            loop {
                let (mut network, mut fetched): (nlm::Raw, u32) = (std::ptr::null_mut(), 0);
                // SAFETY: slot 8 of IEnumNetworks is Next.
                let hr = unsafe {
                    nlm::method::<nlm::Next>(networks.0, nlm::NEXT)(
                        networks.0,
                        1,
                        &mut network,
                        &mut fetched,
                    )
                };
                if hr != 0 || fetched == 0 {
                    return Ok(());
                }
                let network = nlm::Owned(network);
                let mut category = 0;
                // SAFETY: slots 18 and 19 of INetwork are GetCategory and
                // SetCategory.
                unsafe {
                    if nlm::method::<nlm::GetCategory>(network.0, nlm::GET_CATEGORY)(
                        network.0,
                        &mut category,
                    ) >= 0
                        && category == nlm::NLM_NETWORK_CATEGORY_PRIVATE
                    {
                        let hr = nlm::method::<nlm::SetCategory>(network.0, nlm::SET_CATEGORY)(
                            network.0,
                            nlm::NLM_NETWORK_CATEGORY_PUBLIC,
                        );
                        anyhow::ensure!(hr >= 0, "setting a network public: {hr:#x}");
                    }
                }
            }
        })();
        // SAFETY: initialized above.
        unsafe { CoUninitialize() };
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn automatic_logon_is_on_only_for_one() {
        assert!(is_on(Some("1")));
        assert!(is_on(Some(" 1 ")));
        assert!(!is_on(Some("0")));
        assert!(!is_on(Some("")));
        assert!(!is_on(None));
    }

    #[test]
    fn a_new_password_reaches_the_secret_only_for_the_logon_user() {
        assert!(is_logon_user(
            Some("1"),
            Some("Administrator"),
            "ADMINISTRATOR"
        ));
        assert!(!is_logon_user(Some("1"), Some("Administrator"), "alice"));
        assert!(!is_logon_user(
            Some("0"),
            Some("Administrator"),
            "Administrator"
        ));
        assert!(!is_logon_user(None, None, "Administrator"));
    }

    #[test]
    fn the_shell_is_explorer_in_any_case() {
        assert!(is_shell("explorer.exe"));
        assert!(is_shell("EXPLORER.EXE"));
        assert!(!is_shell("explorer"));
        assert!(!is_shell("iexplore.exe"));
    }

    #[test]
    fn an_lsa_string_counts_bytes_and_room_for_a_terminator() {
        assert_eq!(lsa_lengths(0), Some((0, 2)));
        assert_eq!(lsa_lengths(15), Some((30, 32)));
        assert_eq!(lsa_lengths(32766), Some((65532, 65534)));
        assert_eq!(lsa_lengths(32767), None);
        assert_eq!(lsa_lengths(usize::MAX), None);
    }
}
