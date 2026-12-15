//! **The narrow OS calls Vox needs that no safe crate offers** (#218), and so the one Vox crate
//! that allows `unsafe`. Calls use bounded buffers whose lengths are passed in and checked.
//!
//! - [`recv_drops`]: a UDP socket's own drop count.
//! - [`process_args`]: another process's argv (macOS; Linux reads `/proc` without `unsafe`).
//! - [`process_profile_env`]: only the profile-selection environment of a macOS process.
//! - [`replacement_directory`] and [`remove_item`]: Foundation replacement storage and removal.
//! - `nat64_synthesized` (iOS): the address an IPv6-only network reaches an IPv4 one at.
//!
//! **A UDP socket's own drop count.**
//! A receiver whose socket buffer fills drops what arrives next, and the kernel counts it per
//! socket (`sk_drops`, the `d` of `ss -m` and the "drops" column of `/proc/net/udp6`). Vox reads
//! that count on its endpoint's socket and tells the peers sending to it, so a sender does not
//! take the receiver's own overflow for congestion on the path (ADR-024, "Receiver overflow").
//!
//! [`recv_drops`] is one `getsockopt(SOL_SOCKET, SO_MEMINFO)` and the `SK_MEMINFO_DROPS` slot of
//! what it fills. Linux and Android only: elsewhere there is no per-socket counter (macOS counts
//! "dropped due to full socket buffers" for the whole system), and it answers `None`. Read with
//! this rather than `/proc`, whose per-socket table grows with every socket on a busy host; and
//! not in the vendored quinn-udp, which exists only until upstream fixes #414 and is meant to go.
//!
//! The `unsafe` is the call itself: a buffer of `SK_MEMINFO_VARS` `u32`s, its length passed in and
//! checked on return. The descriptor is a plain number to the kernel: a stale one is refused or
//! names another socket, never touches memory.
//!
//! **Another process's argv** (ADR-029 SE-1): whether a harness runs headless (`codex exec`) is
//! said only by its own argv, which a hook reads from its parent. No safe crate reads it on macOS:
//! `sysctl`'s crate asks the node's format first, which `kern.procargs2` has none of, and libproc
//! gives a path and a name, not argv. [`process_args`] is one `sysctl(KERN_PROCARGS2)` into a
//! bounded buffer, parsed with every length checked; anything it cannot read whole is `None`.
#![deny(missing_docs)]

#[cfg(target_os = "macos")]
mod filesystem;
#[cfg(target_os = "macos")]
pub use filesystem::{remove_item, replacement_directory, volume_uuid};

use std::io;

#[cfg(unix)]
use std::os::fd::RawFd;

/// Store, replace, read and forget a boot-scoped secret in Linux's per-user kernel keyring.
/// No session keyring, userspace service or file holds the payload.
#[cfg(target_os = "linux")]
pub mod kernel_key {
    use std::ffi::CString;
    use std::io;

    const USER_KEYRING: libc::c_long = -4;
    const THREAD_KEYRING: libc::c_long = -1;

    fn description(name: &str) -> io::Result<CString> {
        CString::new(name).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
    }

    fn checked(value: libc::c_long) -> io::Result<libc::c_long> {
        if value == -1 {
            Err(io::Error::last_os_error())
        } else {
            Ok(value)
        }
    }

    fn find(name: &str) -> io::Result<libc::c_long> {
        find_in(USER_KEYRING, name)
    }

    fn find_in(keyring: libc::c_long, name: &str) -> io::Result<libc::c_long> {
        let name = description(name)?;
        // SAFETY: both strings are terminated and live for the call; no output pointer.
        checked(unsafe {
            libc::syscall(
                libc::SYS_keyctl,
                10,
                keyring,
                c"user".as_ptr(),
                name.as_ptr(),
                0,
            )
        })
    }

    /// Store `secret` under `name`, readable only by this uid until reboot or explicit removal.
    ///
    /// Any process of this uid may read it, including same-uid containers whose policy permits
    /// `keyctl`; this is broader than access to the daemon's memory. Other uids cannot read it,
    /// and reboot discards it. No expiry is set.
    ///
    /// # Errors
    /// The kernel's refusal (including a disabled keyring or a full per-user quota).
    pub fn store(name: &str, secret: &[u8]) -> io::Result<()> {
        let name = description(name)?;
        // SAFETY: the terminated strings and payload remain live; the exact payload length is
        // supplied, and the kernel copies it during the call.
        let key = checked(unsafe {
            libc::syscall(
                libc::SYS_add_key,
                c"user".as_ptr(),
                name.as_ptr(),
                secret.as_ptr(),
                secret.len(),
                THREAD_KEYRING,
            )
        })?;
        // A fresh login session need not possess the user keyring. Create the key in this
        // thread's possessed ring so its default possessor rights permit SETPERM, then give
        // only this uid rights and publish it to the boot-scoped user ring.
        // SAFETY: SETPERM and LINK take only integer key identifiers and permissions.
        let stored = checked(unsafe { libc::syscall(libc::SYS_keyctl, 5, key, 0x003f_0000_u32) })
            .and_then(|_| checked(unsafe { libc::syscall(libc::SYS_keyctl, 8, key, USER_KEYRING) }))
            .map(|_| ());
        // SAFETY: UNLINK takes integer identifiers. Drop the temporary reference even when
        // setting permissions or linking the user ring failed.
        let unlinked =
            checked(unsafe { libc::syscall(libc::SYS_keyctl, 9, key, THREAD_KEYRING) }).map(|_| ());
        stored.and(unlinked)
    }

    /// Read the named secret into a caller-owned buffer; no payload is persisted.
    ///
    /// # Errors
    /// No key, a kernel refusal, or a payload larger than the buffer. On success the returned
    /// length is at most `buffer.len()`; the caller owns wiping it after use.
    pub fn read(name: &str, buffer: &mut [u8]) -> io::Result<usize> {
        let key = find(name)?;
        // SAFETY: READ is passed the writable buffer's exact length and cannot write beyond it.
        let length = checked(unsafe {
            libc::syscall(libc::SYS_keyctl, 11, key, buffer.as_mut_ptr(), buffer.len())
        })?;
        let length =
            usize::try_from(length).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        if length > buffer.len() {
            return Err(io::Error::from(io::ErrorKind::InvalidData));
        }
        Ok(length)
    }

    /// Revoke and unlink this uid's named secret; a missing key is already forgotten.
    ///
    /// # Errors
    /// The keyring is unavailable or the kernel refuses to search or remove the key.
    pub fn forget(name: &str) -> io::Result<()> {
        // Resolve the ring first: ENOKEY from an unavailable ring is not an absent secret.
        // SAFETY: GET_KEYRING_ID takes integer identifiers and does not write userspace memory.
        let ring = match checked(unsafe { libc::syscall(libc::SYS_keyctl, 0, USER_KEYRING, 1) }) {
            Ok(ring) => ring,
            Err(error) if matches!(error.raw_os_error(), Some(libc::ENOSYS | libc::EOPNOTSUPP)) => {
                return Ok(())
            }
            Err(error) => return Err(error),
        };
        let key = match find_in(ring, name) {
            Ok(key) => key,
            Err(e) if e.raw_os_error() == Some(libc::ENOKEY) => {
                // Confirm that the same user keyring remains available after the search.
                let current =
                    checked(unsafe { libc::syscall(libc::SYS_keyctl, 0, USER_KEYRING, 0) })?;
                if current == ring {
                    return Ok(());
                }
                return Err(io::Error::other(
                    "the user keyring changed while forgetting the key",
                ));
            }
            Err(e) => return Err(e),
        };
        // SAFETY: REVOKE and UNLINK take integer key identifiers, never userspace pointers.
        checked(unsafe { libc::syscall(libc::SYS_keyctl, 3, key) })?;
        checked(unsafe { libc::syscall(libc::SYS_keyctl, 9, key, USER_KEYRING) })?;
        Ok(())
    }
}

/// The socket's cumulative count of datagrams the kernel dropped on receive — its buffer was
/// full, or a filter refused them — since the socket was made. It wraps at `u32::MAX`, so take
/// differences with `wrapping_sub`. `None` where the kernel keeps no such count.
///
/// `fd` is a raw descriptor because the socket is owned elsewhere (inside quinn's runtime
/// wrapper): the caller keeps the socket open across the call. A descriptor that is closed or not
/// a socket only makes the kernel refuse; nothing here reads or writes past the buffer.
///
/// # Errors
/// If the kernel refuses the query (not a socket, or a kernel without `SO_MEMINFO`, which came
/// in Linux 3.9).
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn recv_drops(fd: RawFd) -> io::Result<Option<u32>> {
    // `SK_MEMINFO_VARS` is 9 in every kernel since `SK_MEMINFO_DROPS` (8) was added; a longer
    // array from a later kernel is cut to what was asked for, which the length check allows.
    const SK_MEMINFO_DROPS: usize = 8;
    const VARS: usize = 9;
    let mut info = [0u32; VARS];
    let mut len = libc::socklen_t::try_from(std::mem::size_of_val(&info))
        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    // SAFETY: `info` is a live, writable buffer of `len` bytes for the whole call, and `len` is
    // its exact size; the kernel writes at most `len` bytes and says how many in `len`.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MEMINFO,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let filled = usize::try_from(len).unwrap_or(0) / std::mem::size_of::<u32>();
    Ok((filled > SK_MEMINFO_DROPS).then(|| info[SK_MEMINFO_DROPS]))
}

/// Where the kernel keeps no per-socket drop count: always `None`.
///
/// # Errors
/// Never.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
pub fn recv_drops(_fd: RawFd) -> io::Result<Option<u32>> {
    Ok(None)
}

/// The most bytes [`process_args`] reads: `kern.argmax` is 1 MiB on macOS; argv is far smaller in
/// practice, and a process whose argv and environment exceed this is read as unknown.
pub const MAX_PROCARGS: usize = 1 << 20;

/// `pid`'s argv as the kernel holds it, `argv[0]` first; `None` when it cannot be read whole
/// (the process is gone, belongs to another user, or what came back does not parse).
#[cfg(target_os = "macos")]
#[must_use]
pub fn process_args(pid: u32) -> Option<Vec<String>> {
    parse_procargs2(&read_procargs2(pid)?)
}

#[cfg(target_os = "macos")]
fn read_procargs2(pid: u32) -> Option<Vec<u8>> {
    let pid = libc::c_int::try_from(pid).ok()?;
    let mut mib = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid];
    let mut len: libc::size_t = 0;
    // SAFETY: a size query: no buffer is passed (null, length 0), the kernel writes only `len`,
    // a live local.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len == 0 || len > MAX_PROCARGS {
        return None;
    }
    let mut buf = vec![0u8; len];
    // SAFETY: `buf` is a live, writable buffer of `len` bytes for the whole call, and `len` is its
    // exact size; the kernel writes at most `len` bytes and says how many in `len`.
    let rc = unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            3,
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    if rc != 0 || len > buf.len() {
        return None;
    }
    buf.truncate(len);
    Some(buf)
}

/// The five environment variables used to resolve Vox's profile, in the order
/// `VOX_DATA_DIR`, `VOX_CONFIG_DIR`, `HOME`, `XDG_DATA_HOME`, `XDG_CONFIG_HOME`.
/// Returns `None` when the process environment cannot be read or parsed completely, including
/// when a requested variable is duplicated. Other variables are never returned or persisted.
#[cfg(target_os = "macos")]
#[must_use]
pub fn process_profile_env(pid: u32) -> Option<[Option<std::ffi::OsString>; 5]> {
    use std::os::unix::ffi::OsStringExt as _;

    let buf = read_procargs2(pid)?;
    let argc = usize::try_from(i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?))
        .ok()
        .filter(|n| (1..=4096).contains(n))?;
    let mut at = 4;
    at += buf.get(at..)?.iter().position(|b| *b == 0)?;
    at += buf.get(at..)?.iter().position(|b| *b != 0)?;
    for _ in 0..argc {
        at += buf.get(at..)?.iter().position(|b| *b == 0)? + 1;
    }
    // Hardened processes can return argv only, silently omitting the environment. An empty
    // remainder cannot distinguish that restriction from an empty environment, so refuse it.
    if at >= buf.len() {
        return None;
    }
    let names: [&[u8]; 5] = [
        b"VOX_DATA_DIR",
        b"VOX_CONFIG_DIR",
        b"HOME",
        b"XDG_DATA_HOME",
        b"XDG_CONFIG_HOME",
    ];
    let mut selected: [Option<std::ffi::OsString>; 5] = Default::default();
    while at < buf.len() {
        let remaining = &buf[at..];
        let end = remaining.iter().position(|b| *b == 0)?;
        if end == 0 {
            // Darwin can align later apple strings with NUL padding. Scan the bounded
            // buffer for only our profile keys; unrelated trailer strings are ignored.
            at += 1;
            continue;
        }
        let entry = &remaining[..end];
        if let Some(eq) = entry.iter().position(|b| *b == b'=') {
            if let Some(index) = names.iter().position(|name| *name == &entry[..eq]) {
                if selected[index].is_some() {
                    return None;
                }
                selected[index] = Some(std::ffi::OsString::from_vec(entry[eq + 1..].to_vec()));
            }
        }
        at += end + 1;
    }
    Some(selected)
}

/// `pid`'s argv from `/proc/<pid>/cmdline`, `argv[0]` first; `None` when it cannot be read.
#[cfg(any(target_os = "linux", target_os = "android"))]
#[must_use]
pub fn process_args(pid: u32) -> Option<Vec<String>> {
    let raw = std::fs::read(format!("/proc/{pid}/cmdline")).ok()?;
    if raw.is_empty() || raw.len() > MAX_PROCARGS {
        return None;
    }
    let raw = raw.strip_suffix(&[0]).unwrap_or(&raw);
    raw.split(|b| *b == 0)
        .map(|a| String::from_utf8(a.to_vec()).ok())
        .collect()
}

/// Where Vox reads no other process's argv: always `None`.
#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "android")))]
#[must_use]
pub fn process_args(_pid: u32) -> Option<Vec<String>> {
    None
}

/// **An IPv4 address as an IPv6-only network reaches it** (ADR-057 IO-4): the IPv6 address the
/// system's resolver synthesizes for it under the network's NAT64 prefix (RFC 6146, RFC 7050),
/// or `None` where the network reaches IPv4 as it is, or the resolver said nothing.
///
/// Apple's `getaddrinfo` synthesizes it for an IPv4 literal asked with `AI_DEFAULT` on a network
/// with DNS64/NAT64 (Apple, "Supporting IPv6-only Networks"); a socket handed the IPv4 address
/// itself has no route there. `std` answers a literal without asking the resolver, and no safe
/// crate asks it with these flags. The `unsafe` is the call, a read of the list it returns, each
/// entry's length checked, and its release.
#[cfg(target_os = "ios")]
#[must_use]
pub fn nat64_synthesized(v4: std::net::Ipv4Addr) -> Option<std::net::Ipv6Addr> {
    let host = std::ffi::CString::new(v4.to_string()).ok()?;
    // SAFETY: an all-zero `addrinfo` is integers and null pointers, a valid value.
    let mut hints: libc::addrinfo = unsafe { std::mem::zeroed() };
    hints.ai_flags = libc::AI_DEFAULT;
    hints.ai_family = libc::AF_UNSPEC;
    hints.ai_socktype = libc::SOCK_DGRAM;
    let mut list: *mut libc::addrinfo = std::ptr::null_mut();
    // SAFETY: `host` is terminated and lives for the call; no service is passed; `list` is
    // written only on success, and freed below.
    if unsafe { libc::getaddrinfo(host.as_ptr(), std::ptr::null(), &hints, &mut list) } != 0 {
        return None;
    }
    let mut found = None;
    let mut at = list;
    while found.is_none() && !at.is_null() {
        // SAFETY: `at` is an entry of the list `getaddrinfo` returned, not yet freed.
        let info = unsafe { &*at };
        let whole = usize::try_from(info.ai_addrlen)
            .is_ok_and(|n| n >= std::mem::size_of::<libc::sockaddr_in6>());
        if info.ai_family == libc::AF_INET6 && !info.ai_addr.is_null() && whole {
            // SAFETY: an `AF_INET6` entry's address is a `sockaddr_in6`, its length checked.
            let sin6 = unsafe { info.ai_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
            let ip = std::net::Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            // A v4-mapped answer is the IPv4 address again, not a synthesized one.
            if ip.to_ipv4_mapped().is_none() {
                found = Some(ip);
            }
        }
        at = info.ai_next;
    }
    // SAFETY: `list` is what `getaddrinfo` returned, freed once.
    unsafe { libc::freeaddrinfo(list) };
    found
}

/// Interface indices of up interfaces that have an IPv6 link-local address.
///
/// A link-local address received without a zone must be dialled on a local link. The OS owns
/// these indices; a peer's index has no meaning on this machine.
#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
))]
pub fn ipv6_link_local_scopes() -> io::Result<Vec<u32>> {
    let mut list: *mut libc::ifaddrs = std::ptr::null_mut();
    // SAFETY: `list` is writable; a successful call returns a list freed once below.
    if unsafe { libc::getifaddrs(&mut list) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut scopes = Vec::new();
    let mut at = list;
    while !at.is_null() {
        // SAFETY: `at` belongs to the live list returned by `getifaddrs`.
        let info = unsafe { &*at };
        if info.ifa_flags & libc::IFF_UP as u32 != 0 && !info.ifa_addr.is_null() {
            // SAFETY: a non-null interface address starts with a `sockaddr` family.
            let family = unsafe { (*info.ifa_addr).sa_family };
            if i32::from(family) == libc::AF_INET6 {
                // SAFETY: an AF_INET6 interface address is a `sockaddr_in6`.
                let address =
                    unsafe { info.ifa_addr.cast::<libc::sockaddr_in6>().read_unaligned() };
                if std::net::Ipv6Addr::from(address.sin6_addr.s6_addr).is_unicast_link_local() {
                    // SAFETY: the OS supplied this entry's NUL-terminated interface name.
                    let scope = unsafe { libc::if_nametoindex(info.ifa_name) };
                    if scope != 0 {
                        scopes.push(scope);
                    }
                }
            }
        }
        at = info.ifa_next;
    }
    // SAFETY: `list` is the successful `getifaddrs` result, freed once.
    unsafe { libc::freeifaddrs(list) };
    scopes.sort_unstable();
    scopes.dedup();
    Ok(scopes)
}

/// Interface enumeration is unavailable on this platform.
#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios"
)))]
pub fn ipv6_link_local_scopes() -> io::Result<Vec<u32>> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "IPv6 link-local interface enumeration is unavailable",
    ))
}

/// `KERN_PROCARGS2`'s layout: `argc` (a native `i32`), the executable's path and its terminating
/// NULs, then `argc` NUL-terminated strings (the environment follows, and is not read).
#[cfg(target_os = "macos")]
fn parse_procargs2(buf: &[u8]) -> Option<Vec<String>> {
    let argc = i32::from_ne_bytes(buf.get(..4)?.try_into().ok()?);
    let argc = usize::try_from(argc)
        .ok()
        .filter(|n| (1..=4096).contains(n))?;
    let mut at = 4;
    // The executable's path, then NUL padding up to argv[0].
    at += buf.get(at..)?.iter().position(|b| *b == 0)?;
    at += buf.get(at..)?.iter().position(|b| *b != 0)?;
    let mut args = Vec::with_capacity(argc);
    for _ in 0..argc {
        let rest = buf.get(at..)?;
        let end = rest.iter().position(|b| *b == 0)?;
        args.push(String::from_utf8(rest[..end].to_vec()).ok()?);
        at += end + 1;
    }
    Some(args)
}
