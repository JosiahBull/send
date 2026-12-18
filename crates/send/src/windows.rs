//! Windows subprocesses, environment, and files through Win32 Unicode APIs.

use alloc::{string::String, vec, vec::Vec};
use core::{
    ffi::{c_char, c_int, c_void},
    iter::repeat_n,
    mem::size_of,
    net::Ipv6Addr,
    ptr, slice,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, DUPLICATE_SAME_ACCESS, DuplicateHandle, ERROR_BROKEN_PIPE,
        ERROR_ENVVAR_NOT_FOUND, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE,
        HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, LocalFree, SetHandleInformation, SetLastError,
        WAIT_OBJECT_0,
    },
    Security::SECURITY_ATTRIBUTES,
    Storage::FileSystem::{
        CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_DISK, GetFileSizeEx, GetFileType,
        GetFullPathNameW, OPEN_EXISTING, ReadFile, SearchPathW, WriteFile,
    },
    System::{
        Console::{GetStdHandle, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE},
        Environment::{GetCommandLineW, GetEnvironmentVariableW, SetEnvironmentVariableW},
        Pipes::CreatePipe,
        Threading::{
            CreateProcessW, GetCurrentProcess, GetExitCodeProcess, INFINITE, PROCESS_INFORMATION,
            STARTF_USESTDHANDLES, STARTUPINFOW, WaitForSingleObject,
        },
    },
    UI::Shell::CommandLineToArgvW,
};

use crate::Result;

#[link(name = "msvcrt")]
unsafe extern "C" {
    fn _aligned_malloc(size: usize, alignment: usize) -> *mut c_void;
    fn _aligned_free(pointer: *mut c_void);
    fn abort() -> !;
}

/// Allocator backed by the MSVCRT aligned allocation pair.
struct Allocator;

// SAFETY: The paired CRT functions use the requested alignment and free the same allocation.
unsafe impl alloc::alloc::GlobalAlloc for Allocator {
    unsafe fn alloc(&self, layout: alloc::alloc::Layout) -> *mut u8 {
        // SAFETY: The allocation size and power-of-two alignment come from Layout.
        unsafe { _aligned_malloc(layout.size(), layout.align()) }.cast()
    }

    unsafe fn dealloc(&self, pointer: *mut u8, _: alloc::alloc::Layout) {
        // SAFETY: GlobalAlloc only passes pointers previously returned by _aligned_malloc.
        unsafe {
            _aligned_free(pointer.cast());
        }
    }
}

/// Process allocator.
#[global_allocator]
static ALLOCATOR: Allocator = Allocator;

#[cfg(not(panic = "unwind"))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    // SAFETY: abort terminates the current process and requires no preconditions.
    unsafe { abort() }
}

/// Entry point called by the MinGW C runtime.
#[unsafe(no_mangle)]
extern "C" fn main(_argc: c_int, _argv: *const *const c_char) -> c_int {
    let result = arguments().and_then(|args| {
        let args = args.iter().map(String::as_str).collect::<Vec<_>>();
        crate::run(&args)
    });
    if let Err(message) = result {
        // SAFETY: GetStdHandle does not dereference caller memory.
        let stderr = unsafe { GetStdHandle(STD_ERROR_HANDLE) };
        let _reported = write_all(
            stderr,
            ["send: ", message.trim_end(), "\r\n"].concat().as_bytes(),
        );
        return 1;
    }
    0
}

/// Decode the Unicode command line before the CRT's ANSI conversion can lose characters.
fn arguments() -> Result<Vec<String>> {
    let mut count = 0;
    // SAFETY: The process command line is a valid null-terminated UTF-16 string.
    let args = unsafe { CommandLineToArgvW(GetCommandLineW(), &mut count) };
    if args.is_null() {
        return Err(last_error("read command line"));
    }
    // SAFETY: CommandLineToArgvW returns count live, null-terminated argument strings.
    let result = unsafe {
        slice::from_raw_parts(args, usize::try_from(count).unwrap_or_default())
            .iter()
            .skip(1)
            .map(|arg| {
                let mut length: usize = 0;
                while *arg.add(length) != 0 {
                    length = length.saturating_add(1);
                }
                String::from_utf16(slice::from_raw_parts(*arg, length))
                    .map_err(|_| "invalid Unicode argument".into())
            })
            .collect()
    };
    // SAFETY: The argument array belongs to LocalFree and the Rust strings own their data.
    unsafe {
        LocalFree(args.cast());
    }
    result
}

/// Recognize both path separators accepted by Windows.
pub const PATH_SEPARATORS: [char; 2] = ['/', '\\'];

/// Read the home directory used by Win32 OpenSSH.
pub fn home() -> Result<Option<String>> {
    match env("HOME")? {
        Some(home) => Ok(Some(home)),
        None => env("USERPROFILE"),
    }
}

/// Validate and convert a string for a Win32 W API.
fn wide(value: &str) -> Result<Vec<u16>> {
    if value.contains('\0') {
        return Err("argument contains a null character".into());
    }
    Ok(value.encode_utf16().chain([0]).collect())
}

/// Format the most recent Win32 error.
fn last_error(action: &str) -> String {
    // SAFETY: GetLastError reads this thread's error slot.
    error(action, unsafe { GetLastError() })
}

/// Include the native status code in subprocess and filesystem errors.
fn error(action: &str, code: u32) -> String {
    [
        action,
        " (Windows error ",
        itoa::Buffer::new().format(code),
        ")",
    ]
    .concat()
}

/// Read an environment variable as Unicode.
pub fn env(key: &str) -> Result<Option<String>> {
    let key = wide(key)?;
    // SAFETY: key is null-terminated and a null output pointer requests the size.
    let size = unsafe {
        SetLastError(0);
        GetEnvironmentVariableW(key.as_ptr(), ptr::null_mut(), 0)
    };
    if size == 0 {
        // SAFETY: Read the error from the preceding environment query.
        return match unsafe { GetLastError() } {
            ERROR_ENVVAR_NOT_FOUND => Ok(None),
            0 => Ok(Some(String::new())),
            code => Err(error("read environment", code)),
        };
    }
    let mut buffer = vec![0; size as usize];
    // SAFETY: buffer has room for size UTF-16 code units.
    let count = unsafe { GetEnvironmentVariableW(key.as_ptr(), buffer.as_mut_ptr(), size) };
    if count >= size {
        return Err("environment variable changed while reading it".into());
    }
    buffer.truncate(count as usize);
    String::from_utf16(&buffer)
        .map(Some)
        .map_err(|_| "invalid Unicode environment value".into())
}

/// Override the agent endpoint selected by the user's OpenSSH configuration.
pub fn set_agent(value: &str) -> Result<()> {
    let key = wide("SSH_AUTH_SOCK")?;
    let value = wide(if value.is_empty() { "none" } else { value })?;
    // SAFETY: Both strings are terminated and remain alive through the call.
    if unsafe { SetEnvironmentVariableW(key.as_ptr(), value.as_ptr()) } == 0 {
        return Err(last_error("set SSH_AUTH_SOCK"));
    }
    Ok(())
}

/// Check a bare hostname for IPv6 URL bracketing.
pub fn is_ipv6(host: &str) -> bool {
    host.parse::<Ipv6Addr>().is_ok()
}

/// An owned Windows handle, closed exactly once.
struct Handle(HANDLE);

impl Handle {
    /// Adopt a newly opened handle after checking the API's failure sentinels.
    fn new(raw: HANDLE) -> Result<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE {
            return Err(last_error("open handle"));
        }
        Ok(Self(raw))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: Handle owns a valid Win32 handle.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Set whether a newly created handle can be inherited by a child.
fn security(inherit: bool) -> SECURITY_ATTRIBUTES {
    SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>())
            .expect("security attributes size fits u32"),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: i32::from(inherit),
    }
}

/// Open a path with its handles explicitly shared or inherited.
fn open(path: &[u16], access: u32, inherit: bool) -> Result<Handle> {
    // SAFETY: path is terminated by wide(), and SECURITY_ATTRIBUTES is live through the call.
    Handle::new(unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &security(inherit),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    })
}

/// Read the size of a regular disk file, without reading its contents.
fn file_size(path: &[u16]) -> Result<u64> {
    let handle = open(path, FILE_READ_ATTRIBUTES, false)?;
    let mut size = 0;
    // SAFETY: handle is valid and size is a writable 64-bit integer.
    if unsafe { GetFileType(handle.0) != FILE_TYPE_DISK || GetFileSizeEx(handle.0, &mut size) == 0 }
    {
        return Err("expected a regular file".into());
    }
    u64::try_from(size).map_err(|_| "invalid file size".into())
}

/// Check whether a configured private or public key exists.
pub fn is_file(path: &str) -> bool {
    wide(path).is_ok_and(|path| file_size(&path).is_ok())
}

/// Resolve the absolute disk path and size passed to curl.
pub fn file(path: &str) -> Result<(String, u64)> {
    let path = wide(path)?;
    let size = file_size(&path)?;
    if size == 0 {
        return Err("expected a non-empty regular file".into());
    }
    // SAFETY: path is terminated and the null buffer asks for the required size.
    let capacity = unsafe { GetFullPathNameW(path.as_ptr(), 0, ptr::null_mut(), ptr::null_mut()) };
    if capacity == 0 {
        return Err(last_error("resolve file path"));
    }
    let mut absolute = vec![0; capacity as usize];
    // SAFETY: absolute can receive capacity UTF-16 code units.
    let count = unsafe {
        GetFullPathNameW(
            path.as_ptr(),
            capacity,
            absolute.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    if count == 0 || count >= capacity {
        return Err(last_error("resolve file path"));
    }
    absolute.truncate(count as usize);
    Ok((
        String::from_utf16(&absolute).map_err(|_| "invalid Unicode file path")?,
        size,
    ))
}

/// Write all bytes to a handle or report a broken pipe.
fn write_all(handle: HANDLE, mut bytes: &[u8]) -> core::result::Result<(), u32> {
    while !bytes.is_empty() {
        let length = u32::try_from(bytes.len()).expect("only small messages use this pipe");
        let mut written = 0;
        // SAFETY: bytes is live and length describes its exact size.
        if unsafe {
            WriteFile(
                handle,
                bytes.as_ptr(),
                length,
                &mut written,
                ptr::null_mut(),
            )
        } == 0
            || written == 0
        {
            // SAFETY: GetLastError reads the current thread's error slot.
            return Err(unsafe { GetLastError() });
        }
        bytes = bytes.get(written as usize..).ok_or(ERROR_BROKEN_PIPE)?;
    }
    Ok(())
}

/// Write the result URL to stdout.
pub fn stdout(bytes: &[u8]) -> Result<()> {
    // SAFETY: GetStdHandle does not dereference caller memory.
    let stdout = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    write_all(stdout, bytes).map_err(|code| error("write output", code))
}

/// Create a pipe and prevent the parent end from leaking into the child.
fn pipe(parent_reads: bool) -> Result<[Handle; 2]> {
    let (mut read, mut write) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: Both output pointers and the security attributes are live through the call.
    if unsafe { CreatePipe(&mut read, &mut write, &security(true), 0) } == 0 {
        return Err(last_error("create pipe"));
    }
    let (read, write) = (Handle(read), Handle(write));
    let parent = if parent_reads { &read } else { &write };
    // SAFETY: Parent owns a live pipe end. Clearing inheritance keeps it in this process.
    if unsafe { SetHandleInformation(parent.0, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return Err(last_error("set pipe inheritance"));
    }
    Ok([read, write])
}

/// Supply the child's stderr, duplicating the caller's handle when available.
fn stderr(quiet: bool) -> Result<Handle> {
    if !quiet {
        let mut duplicate = ptr::null_mut();
        // SAFETY: The caller's standard handle is duplicated in the current process.
        let success = unsafe {
            let process = GetCurrentProcess();
            DuplicateHandle(
                process,
                GetStdHandle(STD_ERROR_HANDLE),
                process,
                &mut duplicate,
                0,
                1,
                DUPLICATE_SAME_ACCESS,
            )
        };
        if success != 0 {
            return Ok(Handle(duplicate));
        }
    }
    open(&wide("NUL")?, GENERIC_WRITE, true)
}

/// Look up a real executable in PATH without searching the current directory implicitly.
fn executable(command: &str) -> Result<Vec<u16>> {
    let path = env("PATH")?
        .filter(|path| !path.is_empty())
        .ok_or("PATH is empty")?;
    #[cfg(target_pointer_width = "32")]
    let path = native_system_paths(&path)?;
    let path = wide(&path)?;
    let name = wide(command)?;
    let extension = wide(".exe")?;
    // SAFETY: Input strings are terminated and arguments request only the length.
    let capacity = unsafe {
        SearchPathW(
            path.as_ptr(),
            name.as_ptr(),
            extension.as_ptr(),
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    };
    if capacity == 0 {
        return Err(last_error(command));
    }
    let mut resolved = vec![0; capacity as usize];
    // SAFETY: resolved has space for capacity code units.
    let count = unsafe {
        SearchPathW(
            path.as_ptr(),
            name.as_ptr(),
            extension.as_ptr(),
            capacity,
            resolved.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    if count == 0 || count >= capacity {
        return Err(last_error(command));
    }
    Ok(resolved)
}

/// Prefer the native System32 equivalent at each position in the x86 PATH.
#[cfg(target_pointer_width = "32")]
fn native_system_paths(path: &str) -> Result<String> {
    let Some(root) = env("SystemRoot")? else {
        return Ok(path.into());
    };
    let system32 = [root.as_str(), "\\System32"].concat();
    let native = [root.as_str(), "\\Sysnative"].concat();
    let mut resolved = String::new();
    for entry in path.split(';').filter(|entry| !entry.is_empty()) {
        let directory = entry.trim_matches('"');
        if let Some((prefix, suffix)) = directory.split_at_checked(system32.len())
            && prefix.eq_ignore_ascii_case(&system32)
            && (suffix.is_empty() || suffix.starts_with(PATH_SEPARATORS))
        {
            resolved.push_str(&native);
            resolved.push_str(suffix);
            resolved.push(';');
        }
        resolved.push_str(entry);
        resolved.push(';');
    }
    let _separator = resolved.pop();
    Ok(resolved)
}

/// Quote each argument according to the Windows C runtime's argv rules.
fn command_line(args: &[&str]) -> Result<Vec<u16>> {
    let mut output = Vec::new();
    for arg in args {
        if arg.contains('\0') {
            return Err("subprocess argument contains a null character".into());
        }
        if !output.is_empty() {
            output.push(u16::from(b' '));
        }
        output.push(u16::from(b'"'));
        let mut slashes = 0_usize;
        for unit in arg.encode_utf16() {
            match unit {
                92 => slashes = slashes.saturating_add(1),
                _ => {
                    let count = if unit == u16::from(b'"') {
                        slashes.saturating_mul(2).saturating_add(1)
                    } else {
                        slashes
                    };
                    output.extend(repeat_n(u16::from(b'\\'), count));
                    output.push(unit);
                    slashes = 0;
                }
            }
        }
        output.extend(repeat_n(u16::from(b'\\'), slashes.saturating_mul(2)));
        output.push(u16::from(b'"'));
    }
    output.push(0);
    Ok(output)
}

/// Read at most 1 MiB of child output to bound control-channel memory usage.
fn capture(handle: &Handle) -> Result<String> {
    let mut bytes = Vec::new();
    let mut chunk = [0_u8; 4096];
    loop {
        let mut count = 0;
        // SAFETY: The output buffer and length describe the same live array.
        let success = unsafe {
            ReadFile(
                handle.0,
                chunk.as_mut_ptr(),
                4096,
                &mut count,
                ptr::null_mut(),
            )
        };
        if success == 0 {
            // SAFETY: GetLastError reads the status of ReadFile from this thread.
            let code = unsafe { GetLastError() };
            if code == ERROR_BROKEN_PIPE {
                break;
            }
            return Err(error("read subprocess output", code));
        }
        if count == 0 {
            break;
        }
        let read = chunk
            .get(..count as usize)
            .ok_or("invalid pipe read size")?;
        if bytes.len().saturating_add(read.len()) > 1024 * 1024 {
            return Err("subprocess output exceeded 1 MiB".into());
        }
        bytes.extend_from_slice(read);
    }
    String::from_utf8(bytes).map_err(|_| "subprocess output is not UTF-8".into())
}

/// Result of one OpenSSH or curl invocation.
pub struct Output {
    /// UTF-8 stdout captured from the child.
    pub text: String,
    /// Native process exit code.
    pub status: u32,
}

/// Spawn an executable, pass a short header or nonce, and reap it after reading stdout.
pub fn run(args: &[&str], input: &[u8], quiet: bool) -> Result<Output> {
    let command = args.first().ok_or("missing subprocess executable")?;
    let executable = executable(command)?;
    let mut command_line = command_line(args)?;
    let [output, child_output] = pipe(true)?;
    let (child_input, send_input) = if input.is_empty() {
        (open(&wide("NUL")?, GENERIC_READ, true)?, None)
    } else {
        let [read, write] = pipe(false)?;
        (read, Some(write))
    };
    let stderr = stderr(quiet)?;
    let startup = STARTUPINFOW {
        cb: u32::try_from(size_of::<STARTUPINFOW>()).expect("startup info size fits u32"),
        dwFlags: STARTF_USESTDHANDLES,
        hStdInput: child_input.0,
        hStdOutput: child_output.0,
        hStdError: stderr.0,
        ..STARTUPINFOW::default()
    };
    let mut process = PROCESS_INFORMATION::default();
    // SAFETY: CreateProcessW can modify the live command line. All other inputs
    // and owned child handles stay valid across the call.
    if unsafe {
        CreateProcessW(
            executable.as_ptr(),
            command_line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            0,
            ptr::null(),
            ptr::null(),
            &startup,
            &mut process,
        )
    } == 0
    {
        return Err(last_error(command));
    }
    let thread = Handle(process.hThread);
    let process = Handle(process.hProcess);
    drop((thread, child_input, child_output, stderr));
    let written = send_input.map_or(Ok(()), |handle| write_all(handle.0, input));
    let text = capture(&output);
    drop(output);
    let mut status = 0;
    // SAFETY: process owns the live process handle and status can receive its exit code.
    if unsafe {
        WaitForSingleObject(process.0, INFINITE) != WAIT_OBJECT_0
            || GetExitCodeProcess(process.0, &mut status) == 0
    } {
        return Err(last_error("wait for subprocess"));
    }
    if status == 0 {
        written.map_err(|code| error("write subprocess input", code))?;
    }
    Ok(Output {
        text: text?,
        status,
    })
}
