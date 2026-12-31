//! The session secret of a cached unlock (the daily / weekly window), kept in the Linux kernel's **user keyring**
//! (`keyctl`, through the two syscalls libc names; no new dependency): a `user` key named after the store, readable by
//! this user's processes, with the window as its timeout, gone at the next boot (the keyring lives in kernel memory
//! only). The store file and `device.secret` together no longer open within the window: the session secret is not in
//! any file (format v2, docs/format-v1.md section 12.4).
//!
//! What it does not stop: another process of the same user, or root, on the RUNNING machine within the window can read
//! the key -- the window is a convenience against a casual user, said so in the docs.
//!
//! Where the kernel refuses the keyring (a container whose seccomp filter blocks `add_key`), the secret stays in this
//! process's memory: the window then lasts as long as the process (`serve`), and a one-shot command asks for the
//! passcode again.

use hearth_chat_store::{MemorySessionKeys, Result, SessionKeyStore};
use zeroize::Zeroizing;

const KEY_SPEC_PROCESS_KEYRING: libc::c_long = -2;
const KEY_SPEC_USER_KEYRING: libc::c_long = -4;
const KEYCTL_LINK: libc::c_long = 8;
const KEYCTL_UNLINK: libc::c_long = 9;
const KEYCTL_SETPERM: libc::c_long = 5;
const KEYCTL_SEARCH: libc::c_long = 10;
const KEYCTL_READ: libc::c_long = 11;
const KEYCTL_SET_TIMEOUT: libc::c_long = 15;
const KEYCTL_INVALIDATE: libc::c_long = 21;
// the possessor may do everything; this user may view, read, search, write and set the timeout (no link)
const PERM: libc::c_long = 0x3f00_0000 | 0x0001_0000 | 0x0002_0000 | 0x0004_0000 | 0x0008_0000 | 0x0020_0000;

pub struct KernelKeyring {
    fallback: MemorySessionKeys,
}

impl KernelKeyring {
    pub fn new() -> Self {
        KernelKeyring { fallback: MemorySessionKeys::new() }
    }
}

fn cstr(s: &str) -> std::ffi::CString {
    std::ffi::CString::new(s.replace('\0', "")).expect("no NUL left")
}

fn description(name: &str) -> std::ffi::CString {
    cstr(&format!("hearth-chat:{name}"))
}

/// The key's serial in the user keyring, if there is one.
fn search(name: &str) -> Option<libc::c_long> {
    let ty = cstr("user");
    let desc = description(name);
    // SAFETY: keyctl(KEYCTL_SEARCH, keyring, type, description, dest=0) with two NUL-terminated strings that outlive
    // the call
    let r = unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_SEARCH, KEY_SPEC_USER_KEYRING, ty.as_ptr(), desc.as_ptr(), 0 as libc::c_long) };
    (r > 0).then_some(r)
}

/// The key is made in this process's own keyring first (always "possessed", so its permissions and timeout can be set
/// whatever the login's session keyring is), then linked into the user keyring, where every process of this user finds
/// it, and unlinked from the process keyring. A key that cannot be bounded in time is never left behind.
fn kernel_put(name: &str, secret: &[u8; 32], ttl_ms: u64) -> bool {
    kernel_remove(name);
    let ty = cstr("user");
    let desc = description(name);
    // SAFETY: add_key(type, description, payload, plen, keyring): the payload is 32 readable bytes
    let serial = unsafe {
        libc::syscall(
            libc::SYS_add_key,
            ty.as_ptr(),
            desc.as_ptr(),
            secret.as_ptr() as *const libc::c_void,
            32usize,
            KEY_SPEC_PROCESS_KEYRING,
        )
    };
    if serial <= 0 {
        return false;
    }
    let secs = ttl_ms.div_ceil(1000).clamp(1, u32::MAX as u64) as libc::c_long;
    // SAFETY: keyctl on the serial just made, integer arguments only
    let ok = unsafe {
        libc::syscall(libc::SYS_keyctl, KEYCTL_SET_TIMEOUT, serial, secs) == 0
            && libc::syscall(libc::SYS_keyctl, KEYCTL_SETPERM, serial, PERM) == 0
            && libc::syscall(libc::SYS_keyctl, KEYCTL_LINK, serial, KEY_SPEC_USER_KEYRING) == 0
    };
    // SAFETY: as above
    unsafe {
        libc::syscall(libc::SYS_keyctl, KEYCTL_UNLINK, serial, KEY_SPEC_PROCESS_KEYRING);
        if !ok {
            libc::syscall(libc::SYS_keyctl, KEYCTL_INVALIDATE, serial);
        }
    }
    ok
}

fn kernel_get(name: &str) -> Option<Zeroizing<[u8; 32]>> {
    let serial = search(name)?;
    let mut buf = Zeroizing::new([0u8; 32]);
    // SAFETY: keyctl(KEYCTL_READ, serial, buffer, buflen): the buffer is 32 writable bytes
    let n = unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_READ, serial, buf.as_mut_ptr() as *mut libc::c_void, 32usize) };
    (n == 32).then_some(buf)
}

fn kernel_remove(name: &str) {
    if let Some(serial) = search(name) {
        // SAFETY: integer arguments only
        unsafe { libc::syscall(libc::SYS_keyctl, KEYCTL_INVALIDATE, serial) };
    }
}

impl SessionKeyStore for KernelKeyring {
    fn put(&self, name: &str, secret: &[u8; 32], ttl_ms: u64) -> Result<()> {
        if kernel_put(name, secret, ttl_ms) {
            let _ = self.fallback.remove(name);
            return Ok(());
        }
        self.fallback.put(name, secret, ttl_ms)
    }
    fn get(&self, name: &str) -> Result<Option<Zeroizing<[u8; 32]>>> {
        if let Some(k) = kernel_get(name) {
            return Ok(Some(k));
        }
        self.fallback.get(name)
    }
    fn remove(&self, name: &str) -> Result<()> {
        kernel_remove(name);
        self.fallback.remove(name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_secret_kept_by_one_keeper_is_read_by_another_and_removed() {
        let name = format!("test/{}/{}", std::process::id(), crate::state::now_ms());
        let a = KernelKeyring::new();
        a.put(&name, &[5; 32], 60_000).unwrap();
        // another keeper (as another process of this user would): the kernel's, when the box allows the keyring
        let b = KernelKeyring::new();
        if kernel_get(&name).is_some() {
            assert_eq!(*b.get(&name).unwrap().unwrap(), [5; 32]);
        } else {
            eprintln!("no kernel keyring here: the in-memory fallback is used");
            assert_eq!(*a.get(&name).unwrap().unwrap(), [5; 32]);
        }
        a.remove(&name).unwrap();
        assert!(b.get(&name).unwrap().is_none());
        assert!(a.get(&name).unwrap().is_none());
    }
}
