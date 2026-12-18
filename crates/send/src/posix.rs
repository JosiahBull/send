//! The C entry point and the POSIX calls needed by the client.

use alloc::{
    alloc::{GlobalAlloc, Layout},
    ffi::CString,
    string::String,
    vec::Vec,
};
use core::{
    ffi::{CStr, c_char, c_int},
    mem::{MaybeUninit, align_of},
    ptr, slice,
};

use crate::Result;

#[cfg(all(target_os = "linux", target_feature = "crt-static"))]
#[link(name = "c", kind = "static", modifiers = "-bundle")]
unsafe extern "C" {}

#[cfg(all(target_os = "linux", not(target_feature = "crt-static")))]
#[link(name = "c")]
unsafe extern "C" {}

unsafe extern "C" {
    fn inet_pton(family: c_int, source: *const c_char, address: *mut core::ffi::c_void) -> c_int;
}

/// Validate a bare IPv6 address using libc.
pub fn is_ipv6(host: &str) -> bool {
    let Ok(host) = CString::new(host) else {
        return false;
    };
    let mut address = [0_u32; 4];
    // SAFETY: The hostname is terminated and address has room for an aligned IPv6 value.
    unsafe { inet_pton(libc::AF_INET6, host.as_ptr(), address.as_mut_ptr().cast()) == 1 }
}

/// Allocator backed by libc.
struct Allocator;

// SAFETY: Both allocation paths satisfy Layout and are released by the matching libc free.
unsafe impl GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= align_of::<usize>() {
            // SAFETY: malloc accepts the requested size and meets this allocation’s alignment.
            return unsafe { libc::malloc(layout.size()) }.cast();
        }
        let mut result = ptr::null_mut();
        // SAFETY: The out pointer is writable and Layout supplies a valid alignment.
        if unsafe { libc::posix_memalign(&mut result, layout.align(), layout.size()) } != 0 {
            return ptr::null_mut();
        }
        result.cast()
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _: Layout) {
        // SAFETY: Only pointers returned from this allocator reach dealloc.
        unsafe {
            libc::free(pointer.cast());
        }
    }
}

/// Process allocator.
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

#[cfg(not(panic = "unwind"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: abort takes no pointers and terminates the process.
    unsafe { libc::abort() }
}

/// Entry point called by the C runtime.
#[unsafe(no_mangle)]
unsafe extern "C" fn main(argc: c_int, argv: *const *const c_char) -> c_int {
    // SAFETY: The C runtime supplies argc argument pointers for this call.
    let pointers =
        unsafe { slice::from_raw_parts(argv, usize::try_from(argc).unwrap_or_default()) };
    let args = pointers
        .iter()
        .skip(1)
        .map(|arg| {
            // SAFETY: Every pointer in the C argument array is a terminated string.
            unsafe { CStr::from_ptr(*arg) }.to_str()
        })
        .collect::<core::result::Result<Vec<_>, _>>();
    // SAFETY: SIGPIPE and SIG_IGN are valid signal arguments.
    let result = if unsafe { libc::signal(libc::SIGPIPE, libc::SIG_IGN) } == libc::SIG_ERR {
        Err(last_error("ignore SIGPIPE"))
    } else {
        args.map_err(|_| "expected UTF-8 arguments".into())
            .and_then(|args| crate::run(&args))
    };
    if let Err(message) = result {
        let _reported = write_all(
            libc::STDERR_FILENO,
            ["send: ", message.trim_end(), "\n"].concat().as_bytes(),
        );
        return 1;
    }
    0
}

/// Read the calling thread’s POSIX error code.
fn errno() -> c_int {
    #[cfg(target_os = "macos")]
    // SAFETY: This libc function returns the current thread’s live errno slot.
    unsafe {
        *libc::__error()
    }
    #[cfg(target_os = "linux")]
    // SAFETY: This libc function returns the current thread’s live errno slot.
    unsafe {
        *libc::__errno_location()
    }
}

/// Format an OS error using libc’s description.
fn error(action: &str, code: c_int) -> String {
    // SAFETY: In this single-threaded process the returned string remains live while copied.
    let description = unsafe { CStr::from_ptr(libc::strerror(code)) };
    [
        action,
        ": ",
        description.to_str().unwrap_or("operating system error"),
    ]
    .concat()
}

/// Format the current thread’s POSIX error.
fn last_error(action: &str) -> String {
    error(action, errno())
}

/// The separator used in POSIX paths.
pub const PATH_SEPARATORS: char = '/';

/// Resolve the home directory used for OpenSSH paths.
pub fn home() -> Result<Option<String>> {
    env("HOME")
}

/// Copy a POSIX environment variable into an owned string.
pub fn env(key: &str) -> Result<Option<String>> {
    let key = CString::new(key).map_err(|_| "invalid environment key")?;
    // SAFETY: The key is a terminated buffer and the returned pointer is checked before use.
    let value = unsafe { libc::getenv(key.as_ptr()) };
    if value.is_null() {
        return Ok(None);
    }
    // SAFETY: getenv returned a non-null C string and no environment mutation intervenes.
    unsafe { CStr::from_ptr(value) }
        .to_str()
        .map(|s| Some(s.into()))
        .map_err(|_| "expected a UTF-8 environment variable".into())
}

/// Apply an SSH agent override in this single-threaded process.
pub fn set_agent(value: &str) -> Result<()> {
    let key = c"SSH_AUTH_SOCK".as_ptr();
    let status = if value.is_empty() || value == "none" {
        // SAFETY: key is a terminated string and this process has no other environment callers.
        unsafe { libc::unsetenv(key) }
    } else {
        let value = CString::new(value).map_err(|_| "invalid SSH agent path")?;
        // SAFETY: Both strings live across the call, and no other threads access the environment.
        unsafe { libc::setenv(key, value.as_ptr(), 1) }
    };
    if status < 0 {
        Err(last_error("set SSH_AUTH_SOCK"))
    } else {
        Ok(())
    }
}

/// Return the size of a regular file.
fn regular_file(path: &CStr) -> Result<u64> {
    let mut info = MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: path is a C string and info points to writable native stat storage.
    if unsafe { libc::stat(path.as_ptr(), info.as_mut_ptr()) } < 0 {
        return Err(last_error("read file"));
    }
    // SAFETY: stat initialized info on the successful path.
    let info = unsafe { info.assume_init() };
    if info.st_mode & libc::S_IFMT != libc::S_IFREG || info.st_size < 0 {
        return Err("expected a regular file".into());
    }
    Ok(info.st_size as u64)
}

/// Check for a regular file at the path of an SSH identity.
pub fn is_file(path: &str) -> bool {
    CString::new(path).is_ok_and(|path| regular_file(&path).is_ok())
}

/// Validate the upload file and resolve its absolute path.
pub fn file(path: &str) -> Result<(String, u64)> {
    let path = CString::new(path).map_err(|_| "invalid file path")?;
    let size = regular_file(&path)?;
    if size == 0 {
        return Err("expected a non-empty regular file".into());
    }
    // SAFETY: path is terminated and the null destination requests an allocated result.
    let resolved = unsafe { libc::realpath(path.as_ptr(), ptr::null_mut()) };
    if resolved.is_null() {
        return Err(last_error("resolve file path"));
    }
    // SAFETY: realpath returned a non-null allocated C string.
    let path = unsafe { CStr::from_ptr(resolved) }
        .to_str()
        .map(String::from);
    // SAFETY: The Rust string is owned and libc allocated the original path.
    unsafe {
        libc::free(resolved.cast());
    }
    Ok((path.map_err(|_| "expected a UTF-8 file path")?, size))
}

/// Write a short message to stdout or to a child’s stdin.
fn write_all(fd: c_int, mut bytes: &[u8]) -> core::result::Result<(), c_int> {
    while !bytes.is_empty() {
        // SAFETY: bytes is a live buffer whose exact length is passed to write.
        let count = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if count < 0 {
            let code = errno();
            if code == libc::EINTR {
                continue;
            }
            return Err(code);
        }
        if count == 0 {
            return Err(libc::EIO);
        }
        bytes = bytes.get(count as usize..).ok_or(libc::EIO)?;
    }
    Ok(())
}

/// Write the final download URL.
pub fn stdout(bytes: &[u8]) -> Result<()> {
    write_all(libc::STDOUT_FILENO, bytes).map_err(|code| error("write output", code))
}

/// Owned POSIX file descriptor.
struct Fd(c_int);

impl Drop for Fd {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the descriptor and closes it once.
        unsafe {
            libc::close(self.0);
        }
    }
}

/// Create two owned pipe ends above the standard descriptors.
fn pipe() -> Result<[Fd; 2]> {
    let mut fds = [0; 2];
    // SAFETY: fds has writable space for both returned descriptors.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } < 0 {
        return Err(last_error("pipe"));
    }
    let mut fds = fds.map(Fd);
    // Redirection must work even when the caller starts with a closed standard fd.
    for fd in &mut fds {
        if fd.0 <= libc::STDERR_FILENO {
            // SAFETY: fd is owned and F_DUPFD takes an integer minimum descriptor.
            let replacement = unsafe { libc::fcntl(fd.0, libc::F_DUPFD, libc::STDERR_FILENO + 1) };
            if replacement < 0 {
                return Err(last_error("duplicate pipe"));
            }
            *fd = Fd(replacement);
        }
    }
    Ok(fds)
}

/// Read bounded UTF-8 subprocess stdout.
fn capture(fd: &Fd) -> Result<String> {
    let mut text = Vec::new();
    let mut buffer = [0_u8; 4096];
    loop {
        // SAFETY: buffer is writable and its full size is passed to read.
        let count = unsafe { libc::read(fd.0, buffer.as_mut_ptr().cast(), buffer.len()) };
        match count {
            0 => break,
            n if n < 0 => {
                if errno() != libc::EINTR {
                    return Err(last_error("read subprocess output"));
                }
            }
            n => {
                let chunk = buffer.get(..n as usize).ok_or("invalid pipe read size")?;
                if text.len().saturating_add(chunk.len()) > 1024 * 1024 {
                    return Err("subprocess output exceeded 1 MiB".into());
                }
                text.extend_from_slice(chunk);
            }
        }
    }
    String::from_utf8(text).map_err(|_| "subprocess output is not UTF-8".into())
}

/// Own the native subprocess file actions.
struct Actions(libc::posix_spawn_file_actions_t);
/// Own the native subprocess attributes.
struct Attributes(libc::posix_spawnattr_t);

impl Drop for Actions {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns an initialized file-actions object.
        unsafe {
            libc::posix_spawn_file_actions_destroy(&mut self.0);
        }
    }
}
impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns an initialized attributes object.
        unsafe {
            libc::posix_spawnattr_destroy(&mut self.0);
        }
    }
}

/// Handle the direct errno return convention used by spawn APIs.
fn check_spawn(code: c_int) -> Result<()> {
    if code == 0 {
        Ok(())
    } else {
        Err(error("configure subprocess", code))
    }
}

impl Actions {
    /// Initialize the native object and give it an owning wrapper.
    fn new() -> Result<Self> {
        let mut actions = MaybeUninit::zeroed();
        // SAFETY: actions points at writable native storage.
        check_spawn(unsafe { libc::posix_spawn_file_actions_init(actions.as_mut_ptr()) })?;
        // SAFETY: The successful init call initialized the file actions.
        Ok(Self(unsafe { actions.assume_init() }))
    }

    /// Duplicate one end of a pipe into the child and close its original ends.
    fn redirect(&mut self, source: &Fd, target: c_int, pipe: &[&Fd; 2]) -> Result<()> {
        // SAFETY: The initialized actions and owned pipe descriptors are valid.
        check_spawn(unsafe {
            libc::posix_spawn_file_actions_adddup2(&mut self.0, source.0, target)
        })?;
        for fd in pipe {
            // SAFETY: The initialized actions and owned descriptor are valid.
            check_spawn(unsafe { libc::posix_spawn_file_actions_addclose(&mut self.0, fd.0) })?;
        }
        Ok(())
    }
}

impl Attributes {
    /// Initialize the native object and give it an owning wrapper.
    fn new() -> Result<Self> {
        let mut attrs = MaybeUninit::zeroed();
        // SAFETY: attrs points at writable native attribute storage.
        check_spawn(unsafe { libc::posix_spawnattr_init(attrs.as_mut_ptr()) })?;
        // SAFETY: The successful init call initialized the attributes.
        let mut attrs = Self(unsafe { attrs.assume_init() });
        let mut defaults = MaybeUninit::zeroed();
        // SAFETY: defaults points at writable native signal-set storage.
        if unsafe { libc::sigemptyset(defaults.as_mut_ptr()) } < 0 {
            return Err(last_error("clear signal set"));
        }
        // SAFETY: sigemptyset succeeded on this path.
        let mut defaults = unsafe { defaults.assume_init() };
        // SAFETY: defaults is an initialized signal set and SIGPIPE is valid.
        if unsafe { libc::sigaddset(&mut defaults, libc::SIGPIPE) } < 0 {
            return Err(last_error("set SIGPIPE default"));
        }
        // SAFETY: The native attributes and signal set are initialized.
        check_spawn(unsafe { libc::posix_spawnattr_setsigdefault(&mut attrs.0, &defaults) })?;
        // SAFETY: The attribute object is initialized and the mask is a valid POSIX flag.
        check_spawn(unsafe {
            libc::posix_spawnattr_setflags(
                &mut attrs.0,
                c_int::from(libc::POSIX_SPAWN_SETSIGDEF)
                    .try_into()
                    .expect("signal flag fits c_short"),
            )
        })?;
        Ok(attrs)
    }
}

/// Read the current process environment pointer for posix_spawnp.
fn environment() -> *mut *mut c_char {
    #[cfg(target_os = "macos")]
    // SAFETY: Darwin supplies a live pointer to this process’s environment pointer.
    unsafe {
        *libc::_NSGetEnviron()
    }
    #[cfg(target_os = "linux")]
    {
        unsafe extern "C" {
            static mut environ: *mut *mut c_char;
        }
        // SAFETY: The C runtime maintains environ in this single-threaded process.
        unsafe { environ }
    }
}

/// Subprocess exit status and captured stdout.
pub struct Output {
    /// Captured UTF-8 stdout.
    pub text: String,
    /// Exit code or a conventional signal-derived status.
    pub status: c_int,
}

/// Spawn the selected tool, exchange small control messages, and reap the child.
pub fn run(command: &[&str], input: &[u8], quiet: bool) -> Result<Output> {
    let executable = command.first().ok_or("missing subprocess executable")?;
    let args = command
        .iter()
        .map(|arg| CString::new(*arg))
        .collect::<core::result::Result<Vec<_>, _>>()
        .map_err(|_| "invalid subprocess argument")?;
    let name = args
        .first()
        .ok_or("missing subprocess executable")?
        .as_ptr();
    let mut argv = args
        .iter()
        .map(|arg| arg.as_ptr().cast_mut())
        .collect::<Vec<_>>();
    argv.push(ptr::null_mut());

    let [read_end, write_end] = pipe()?;
    let stdin = if input.is_empty() {
        None
    } else {
        Some(pipe()?)
    };
    let mut actions = Actions::new()?;
    let attrs = Attributes::new()?;
    actions.redirect(&write_end, libc::STDOUT_FILENO, &[&read_end, &write_end])?;
    if let Some([read, write]) = &stdin {
        actions.redirect(read, libc::STDIN_FILENO, &[read, write])?;
    }
    if quiet {
        // SAFETY: The actions are initialized and the device path is a static C string.
        check_spawn(unsafe {
            libc::posix_spawn_file_actions_addopen(
                &mut actions.0,
                libc::STDERR_FILENO,
                c"/dev/null".as_ptr(),
                libc::O_WRONLY,
                0,
            )
        })?;
    }

    let mut pid = 0;
    // SAFETY: The initialized spawn objects and terminated argument arrays live through the call.
    let code = unsafe {
        libc::posix_spawnp(
            &mut pid,
            name,
            &actions.0,
            &attrs.0,
            argv.as_ptr(),
            environment(),
        )
    };
    if code != 0 {
        return Err(error(executable, code));
    }
    drop(write_end);
    // Curl consumes the short header before producing its response; ssh-keygen
    // consumes the fixed-size nonce before emitting the signature.
    let written = if let Some([read, write]) = stdin {
        drop(read);
        write_all(write.0, input)
    } else {
        Ok(())
    };
    let output = capture(&read_end);
    drop(read_end);
    let mut status = 0;
    // SAFETY: pid names the spawned child and status is writable.
    while unsafe { libc::waitpid(pid, &mut status, 0) } < 0 {
        if errno() != libc::EINTR {
            return Err(last_error("wait for subprocess"));
        }
    }
    let status = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        128_i32.saturating_add(libc::WTERMSIG(status))
    };
    if status == 0 {
        written.map_err(|code| error("write subprocess input", code))?;
    }
    Ok(Output {
        text: output?,
        status,
    })
}
