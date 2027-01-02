//! The network of a container that gets out only through the CONNECT proxy.
//!
//! An AppContainer without network capabilities reaches nothing but the
//! listeners of its own package, and Windows takes a listener for one of a
//! package if the thread that opened it had a token of that package. So the
//! proxy, which runs outside, lets a thread open its listeners with such a
//! token. Neither another AppContainer nor an ordinary program reaches them.
//!
//! Nothing may be handed over the other way round: a socket that `mcp-writ`
//! made keeps the rights of `mcp-writ` in the hands of the process.

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::HANDLE;
use windows::Win32::Security::{
    DuplicateTokenEx, EqualSid, GetTokenInformation, SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES,
    SecurityImpersonation, TOKEN_ACCESS_MASK, TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY,
    TOKEN_DUPLICATE, TOKEN_GROUPS, TOKEN_IMPERSONATE, TOKEN_QUERY, TokenCapabilities,
    TokenImpersonation,
};
use windows::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken, SetThreadToken};
use windows::core::{s, w};

use super::AppContainerSandbox;
use crate::error::{SandboxStage, WardenError};

/// How many ports are tried for one that is free for IPv4 and IPv6.
const TRIES: usize = 16;

/// Not in the import libraries of older Windows versions, so it is looked up.
type CreateAppContainerToken = unsafe extern "system" fn(
    HANDLE,
    *const SECURITY_CAPABILITIES,
    *mut HANDLE,
) -> windows::core::BOOL;

impl AppContainerSandbox {
    /// Listeners on this machine that only processes of this container reach,
    /// all with one port: 127.0.0.1, and `::1` where there is IPv6.
    pub(in crate::warden) fn listen_for_proxy(&self) -> Result<Vec<TcpListener>, WardenError> {
        let failed = |what: &str, e: &dyn std::fmt::Display| {
            WardenError::sandbox_setup(
                SandboxStage::Prepare,
                format!("the listener of the CONNECT proxy: {what}: {e}"),
            )
        };
        // Loads what sockets need with the rights of `mcp-writ`.
        drop(TcpListener::bind((Ipv4Addr::LOCALHOST, 0)));
        let token = self
            .lent_token()
            .map_err(|e| failed("no token of the AppContainer", &e))?;
        // A thread of its own: should it be unable to give the token back, no
        // other work runs on it.
        let thread = std::thread::Builder::new().spawn(move || {
            // SAFETY: the token is alive until this thread ends.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { SetThreadToken(None, Some(HANDLE(token.as_raw_handle()))) }?;
            let listeners = listen_on_one_port();
            // SAFETY: takes the token from this thread.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            unsafe { SetThreadToken(None, None) }?;
            listeners
        });
        thread
            .map_err(|e| failed("cannot start its thread", &e))?
            .join()
            .unwrap_or_else(|_| Err(io::Error::other("its thread failed")))
            .map_err(|e| failed("cannot be opened", &e))
    }

    /// A token of this container without capabilities that a thread can take.
    fn lent_token(&self) -> io::Result<OwnedHandle> {
        // SAFETY: a module that every process has, and constant names.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let create = unsafe {
            GetProcAddress(
                GetModuleHandleW(w!("kernelbase.dll"))?,
                s!("CreateAppContainerToken"),
            )
        };
        let create = create.ok_or_else(|| {
            io::Error::other("this version of Windows has no CreateAppContainerToken")
        })?;
        // SAFETY: the type that the Windows SDK gives this function.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let create: CreateAppContainerToken = unsafe { std::mem::transmute(create) };
        // SAFETY: a pseudo handle that needs no closing.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let process = unsafe { GetCurrentProcess() };
        let own = open_token(
            process,
            TOKEN_DUPLICATE
                | TOKEN_QUERY
                | TOKEN_ASSIGN_PRIMARY
                | TOKEN_IMPERSONATE
                | TOKEN_ADJUST_DEFAULT,
        )?;
        let security = SECURITY_CAPABILITIES {
            AppContainerSid: self.container_sid,
            ..Default::default()
        };
        let mut primary = HANDLE::default();
        // SAFETY: every argument outlives the call, which writes one handle.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let primary = unsafe {
            create(HANDLE(own.as_raw_handle()), &security, &mut primary).ok()?;
            OwnedHandle::from_raw_handle(primary.0)
        };
        let mut lent = HANDLE::default();
        // SAFETY: as above.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            DuplicateTokenEx(
                HANDLE(primary.as_raw_handle()),
                TOKEN_QUERY | TOKEN_IMPERSONATE,
                None,
                SecurityImpersonation,
                TokenImpersonation,
                &mut lent,
            )?;
            Ok(OwnedHandle::from_raw_handle(lent.0))
        }
    }

    /// Refuses a suspended `process` that could go around its proxy: its token
    /// may have no capabilities but those this launch made for shared files.
    pub(in crate::warden) fn check_behind_proxy(&self, process: HANDLE) -> Result<(), WardenError> {
        if !self.behind_proxy {
            return Ok(());
        }
        let failed = |detail: String| WardenError::sandbox_setup(SandboxStage::Apply, detail);
        let foreign = self
            .foreign_capabilities(process)
            .map_err(|e| failed(format!("read the capabilities of the process: {e}")))?;
        match foreign {
            0 => Ok(()),
            more => Err(failed(format!(
                "the process has {more} capabilities beside those for its files, so it could go \
                 around the CONNECT proxy"
            ))),
        }
    }

    /// How many capabilities `process` has that no shared grant stands for.
    pub(in crate::warden) fn foreign_capabilities(&self, process: HANDLE) -> io::Result<usize> {
        let token = open_token(process, TOKEN_QUERY)?;
        let token = HANDLE(token.as_raw_handle());
        let mut need = 0u32;
        // SAFETY: asks for the size only.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let _ = unsafe { GetTokenInformation(token, TokenCapabilities, None, 0, &mut need) };
        // No size: the token has none.
        if need == 0 {
            return Ok(0);
        }
        // Aligned for the pointers in the answer.
        let mut answer = vec![0usize; (need as usize).div_ceil(size_of::<usize>())];
        // SAFETY: `answer` has `need` bytes.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        unsafe {
            GetTokenInformation(
                token,
                TokenCapabilities,
                Some(answer.as_mut_ptr().cast()),
                need,
                &mut need,
            )
        }?;
        let base = answer.as_ptr().cast::<u8>();
        // SAFETY: the answer starts with the number of entries.
        // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
        let count = unsafe { (*base.cast::<TOKEN_GROUPS>()).GroupCount } as usize;
        let first = std::mem::offset_of!(TOKEN_GROUPS, Groups);
        let size = size_of::<SID_AND_ATTRIBUTES>();
        if count
            .checked_mul(size)
            .and_then(|entries| entries.checked_add(first))
            .is_none_or(|end| end > size_of_val(answer.as_slice()))
        {
            return Err(io::Error::other("a malformed list"));
        }
        let foreign = (0..count).filter(|at| {
            // SAFETY: inside the answer, as checked above; its identifiers
            // point into it too.
            // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
            let sid = unsafe {
                let entry = base.add(first + at * size).cast::<SID_AND_ATTRIBUTES>();
                (*entry).Sid
            };
            !self.shared.iter().any(|grant| {
                // SAFETY: two valid identifiers.
                // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
                unsafe { EqualSid(sid, grant.sid().as_psid()) }.is_ok()
            })
        });
        Ok(foreign.count())
    }
}

fn open_token(process: HANDLE, access: TOKEN_ACCESS_MASK) -> io::Result<OwnedHandle> {
    let mut token = HANDLE::default();
    // SAFETY: writes one handle, which is owned from here on.
    // nosemgrep: rust.lang.security.unsafe-usage.unsafe-usage
    unsafe {
        OpenProcessToken(process, access, &mut token)?;
        Ok(OwnedHandle::from_raw_handle(token.0))
    }
}

fn listen_on_one_port() -> io::Result<Vec<TcpListener>> {
    let mut last = None;
    for _ in 0..TRIES {
        let first = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        let port = first.local_addr()?.port();
        match TcpListener::bind((IpAddr::V6(Ipv6Addr::LOCALHOST), port)) {
            Ok(second) => return Ok(vec![first, second]),
            // WSAEAFNOSUPPORT, WSAEADDRNOTAVAIL: there is no IPv6.
            Err(e) if matches!(e.raw_os_error(), Some(10047 | 10049)) => return Ok(vec![first]),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| io::Error::other("no free port")))
}
