//! Whose a mount namespace is: the one call that laying a sandbox's covers again needs and that
//! takes `unsafe` code, which every library crate of the workspace forbids.
//!
//! A sandbox's mounts can be changed only from within the user namespace that made them, and the
//! processes of a sandbox live in one further in, so it is asked of the mount namespace itself.

use std::os::fd::{BorrowedFd, OwnedFd};

use rustix::ioctl::{Ioctl, IoctlOutput, Opcode, opcode};

/// `NS_GET_USERNS` (`ioctl_ns(2)`): a descriptor of the user namespace that owns the namespace asked.
struct OwningUserNamespace;

// SAFETY: the request takes no argument and answers with a new descriptor, close-on-exec, that is
// this process's own, or an error, which `ioctl` returns before `output_from_ptr` is reached.
#[allow(unsafe_code)]
unsafe impl Ioctl for OwningUserNamespace {
    type Output = OwnedFd;

    const IS_MUTATING: bool = false;

    fn opcode(&self) -> Opcode {
        opcode::none(0xb7, 0x1)
    }

    fn as_ptr(&mut self) -> *mut std::ffi::c_void {
        std::ptr::null_mut()
    }

    unsafe fn output_from_ptr(
        out: IoctlOutput,
        _: *mut std::ffi::c_void,
    ) -> rustix::io::Result<Self::Output> {
        use std::os::fd::FromRawFd as _;
        // SAFETY: a call that did not fail answers with the new descriptor.
        Ok(unsafe { OwnedFd::from_raw_fd(out) })
    }
}

/// The user namespace that owns the mount namespace `mounts`.
pub(crate) fn owner(mounts: BorrowedFd<'_>) -> std::io::Result<OwnedFd> {
    // SAFETY: the request is `ioctl_ns(2)`'s own for a namespace's descriptor, and what is no
    // namespace's answers `ENOTTY`.
    #[allow(unsafe_code)]
    let owner = unsafe { rustix::ioctl::ioctl(mounts, OwningUserNamespace) };
    Ok(owner?)
}
