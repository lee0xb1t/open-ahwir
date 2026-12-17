//! Minimal headless client for the Noumen control device.
//!
//! This intentionally contains only the commands needed by the runtime test
//! runner. It mirrors the ABI in `loader/windows/kernel/common/command.h`.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::Path;
use std::ptr;

use ntapi::ntrtl::RtlNtStatusToDosError;
use windows_sys::Win32::Foundation::{
    CloseHandle, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;

pub const PROTOCOL_VERSION: u32 = 4;
pub const DEVICE_PATH: &str = r"\\.\Noumen";
pub const IOCTL_EXECUTE: u32 = 0x0022_2000;
pub const MAX_IOCTL_OUTPUT: usize = 1024 * 1024;
pub const MAX_PATH_CHARS: usize = 260;
pub const PING_MAGIC: u32 = 0x504F_4E47;
pub const PONG_MAGIC: u64 = 0x504F_4E47;
pub const PROCESSOR_ANY: u32 = 0xFFFF_FFFF;

pub const STATE_UNLOADED: u32 = 0;
pub const STATE_LOADING: u32 = 1;
pub const STATE_RUNNING: u32 = 2;
pub const STATE_FAILED: u32 = 3;

pub const EPT_TEST_VERSION: u32 = 1;
pub const EPT_TEST_DETOUR_1PAGE: u32 = 0x01;
pub const EPT_TEST_HIDE_1PAGE: u32 = 0x02;
pub const EPT_TEST_DETOUR_CROSS_PAGE: u32 = 0x04;
pub const EPT_TEST_RAW_HOOK: u32 = 0x08;
pub const EPT_TEST_REAL_FUNCTION: u32 = 0x10;
pub const EPT_TEST_ALL: u32 =
    EPT_TEST_DETOUR_1PAGE
        | EPT_TEST_HIDE_1PAGE
        | EPT_TEST_DETOUR_CROSS_PAGE
        | EPT_TEST_RAW_HOOK
        | EPT_TEST_REAL_FUNCTION;
pub const EPT_TEST_DEFAULT_ITERATIONS: u32 = 32;
pub const EPT_TEST_MAX_ITERATIONS: u32 = 10_000;

pub const RUNTIME_STATE_VERSION: u32 = 1;
pub const BACKEND_VMX: u32 = 1;
pub const BACKEND_SVM: u32 = 2;

pub const VMCALL_TEST_VERSION: u32 = 1;
pub const VMCALL_TEST_LOGS: u32 = 0x0001;
pub const VMCALL_TEST_EXTRA_DATA: u32 = 0x0002;
pub const VMCALL_TEST_SYSTEM_CR3: u32 = 0x0004;
pub const VMCALL_TEST_READ_SELF: u32 = 0x0008;
pub const VMCALL_TEST_MEM_QUERY: u32 = 0x0010;
pub const VMCALL_TEST_MEM_MAP: u32 = 0x0020;
pub const VMCALL_TEST_MEM_STATS: u32 = 0x0040;
pub const VMCALL_TEST_MEM_BATCH: u32 = 0x0080;
pub const VMCALL_TEST_MEM_SCAN: u32 = 0x0100;
pub const VMCALL_TEST_SET_PHYS_RANGE: u32 = 0x0200;
pub const VMCALL_TEST_WIN_OFFSETS: u32 = 0x0400;
pub const VMCALL_TEST_UNSUPPORTED: u32 = 0x0800;
pub const VMCALL_TEST_ALL: u32 = VMCALL_TEST_LOGS
    | VMCALL_TEST_EXTRA_DATA
    | VMCALL_TEST_SYSTEM_CR3
    | VMCALL_TEST_READ_SELF
    | VMCALL_TEST_MEM_QUERY
    | VMCALL_TEST_MEM_MAP
    | VMCALL_TEST_MEM_STATS
    | VMCALL_TEST_MEM_BATCH
    | VMCALL_TEST_MEM_SCAN
    | VMCALL_TEST_SET_PHYS_RANGE
    | VMCALL_TEST_WIN_OFFSETS
    | VMCALL_TEST_UNSUPPORTED;

#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Ping = 0,
    GetInfo = 1,
    GetKernelArgs = 2,
    SetImagePath = 4,
    SetLogPath = 5,
    StartHypervisor = 6,
    StopHypervisor = 7,
    HypercallPing = 8,
    ReadKernelImage = 11,
    EptTest = 16,
    HideSelf = 17,
    RuntimeState = 18,
    VmcallTest = 19,
}

impl Command {
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    pub const fn name(self) -> &'static str {
        match self {
            Self::Ping => "Ping",
            Self::GetInfo => "GetInfo",
            Self::GetKernelArgs => "GetKernelArgs",
            Self::SetImagePath => "SetImagePath",
            Self::SetLogPath => "SetLogPath",
            Self::StartHypervisor => "StartHypervisor",
            Self::StopHypervisor => "StopHypervisor",
            Self::HypercallPing => "HypercallPing",
            Self::ReadKernelImage => "ReadKernelImage",
            Self::EptTest => "EptTest",
            Self::HideSelf => "HideSelf",
            Self::RuntimeState => "RuntimeState",
            Self::VmcallTest => "VmcallTest",
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RequestHeader {
    pub protocol_version: u32,
    pub command: u32,
    pub input_length: u32,
    pub output_length: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResponseHeader {
    pub protocol_version: u32,
    pub command: u32,
    pub status: i32,
    pub output_length: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Ping {
    pub value: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PingResponse {
    pub value: u32,
    pub magic: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Info {
    pub protocol_version: u32,
    pub state: u32,
    pub last_status: i32,
    pub cpu_count: u32,
    pub start_processor: u32,
    pub single_core: u32,
    pub kernel_base: u64,
    pub kernel_size: u64,
    pub entry_point: u64,
    pub symbol_base: u64,
    pub symbol_count: u32,
    pub log_size: u32,
    pub hypercall_key: u64,
}

impl Info {
    pub const fn is_running(&self) -> bool {
        self.state == STATE_RUNNING
    }

    pub const fn state_name(&self) -> &'static str {
        match self.state {
            STATE_UNLOADED => "Unloaded",
            STATE_LOADING => "Loading",
            STATE_RUNNING => "Running",
            STATE_FAILED => "Failed",
            _ => "Unknown",
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StartHypervisor {
    pub single_core: u32,
    pub randomize_core: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HypercallPingRequest {
    pub nonce: u64,
    pub processor: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HypercallPingResponse {
    pub reply: u64,
    pub processor: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadKernelImageRequest {
    pub offset: u32,
    pub length: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EptTestRequest {
    pub tests: u32,
    pub iterations: u32,
    pub reserved0: u32,
    pub reserved1: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EptTestResponse {
    pub version: u32,
    pub tests: u32,
    pub passed: u32,
    pub failed: u32,
    pub status: i32,
    pub hook_reply: u64,
    pub checks: u64,
    pub failures: u64,
    pub processors: u32,
    pub iterations: u32,
    pub reserved0: u32,
    pub reserved1: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HideSelfRequest {
    pub processor: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HideSelfResponse {
    pub reply: u64,
    pub processor: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeStateRequest {
    pub processor: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RuntimeState {
    pub version: u32,
    pub size: u32,
    pub backend: u32,
    pub features: u32,
    pub cpu_id: u32,
    pub cpu_count: u32,
    pub page_pool_total: u32,
    pub page_pool_used: u32,
    pub page_pool_free: u32,
    pub kernel_image_pages: u32,
    pub hide_self_generation: u32,
    pub hide_self_pages: u32,
    pub hook_generation: u32,
    pub hook_active: u32,
    pub vmm_table_pages: u32,
    pub vmm_mode: u32,
    pub reserved: [u64; 8],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmcallTestRequest {
    pub version: u32,
    pub tests: u32,
    pub processor: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VmcallTestResponse {
    pub version: u32,
    pub tests: u32,
    pub passed: u32,
    pub failed: u32,
    pub status: i32,
    pub checks: u32,
    pub failures: u32,
    pub backend: u32,
    pub last_reply: u64,
    pub last_value: u64,
}

impl RuntimeState {
    pub const fn backend_name(&self) -> &'static str {
        match self.backend {
            BACKEND_VMX => "VMX",
            BACKEND_SVM => "SVM",
            _ => "unknown",
        }
    }

    pub const fn vmm_mode_name(&self) -> &'static str {
        match self.vmm_mode {
            1 => "1GiB",
            2 => "2MiB",
            _ => "unknown",
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct PathRequest {
    pub length: u32,
    pub reserved: u32,
    pub path: [u16; MAX_PATH_CHARS],
}

const _: () = assert!(std::mem::size_of::<RequestHeader>() == 16);
const _: () = assert!(std::mem::size_of::<ResponseHeader>() == 16);
const _: () = assert!(std::mem::size_of::<Info>() == 72);
const _: () = assert!(std::mem::size_of::<StartHypervisor>() == 8);
const _: () = assert!(std::mem::size_of::<HypercallPingRequest>() == 16);
const _: () = assert!(std::mem::size_of::<HypercallPingResponse>() == 16);
const _: () = assert!(std::mem::size_of::<ReadKernelImageRequest>() == 8);
const _: () = assert!(std::mem::size_of::<EptTestRequest>() == 16);
const _: () = assert!(std::mem::size_of::<EptTestResponse>() == 64);
const _: () = assert!(std::mem::size_of::<HideSelfRequest>() == 8);
const _: () = assert!(std::mem::size_of::<HideSelfResponse>() == 16);
const _: () = assert!(std::mem::size_of::<RuntimeStateRequest>() == 8);
const _: () = assert!(std::mem::size_of::<RuntimeState>() == 128);
const _: () = assert!(std::mem::size_of::<VmcallTestRequest>() == 16);
const _: () = assert!(std::mem::size_of::<VmcallTestResponse>() == 48);
const _: () = assert!(std::mem::size_of::<PathRequest>() == 528);

pub struct Device {
    handle: HANDLE,
}

impl Device {
    pub fn open() -> Result<Self, Error> {
        let path = wide(DEVICE_PATH);
        let handle = unsafe {
            CreateFileW(
                path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };

        if handle == INVALID_HANDLE_VALUE {
            return Err(Error::Open(io::Error::last_os_error()));
        }

        Ok(Self { handle })
    }

    pub fn ping(&self, value: u32) -> Result<u32, Error> {
        let request = Ping { value, reserved: 0 };
        let payload = self.execute(
            Command::Ping,
            as_bytes(&request),
            std::mem::size_of::<PingResponse>(),
        )?;
        let response: PingResponse = read_struct(&payload)?;

        if response.magic != PING_MAGIC {
            return Err(Error::InvalidResponse(format!(
                "Ping magic expected 0x{PING_MAGIC:08X}, got 0x{:08X}",
                response.magic
            )));
        }

        Ok(response.value)
    }

    pub fn get_info(&self) -> Result<Info, Error> {
        let payload = self.execute(Command::GetInfo, &[], std::mem::size_of::<Info>())?;
        read_struct(&payload)
    }

    pub fn get_kernel_args(&self) -> Result<[u8; 168], Error> {
        let payload =
            self.execute(Command::GetKernelArgs, &[], 168)?;
        if payload.len() != 168 {
            return Err(Error::TruncatedResponse {
                expected: 168,
                actual: payload.len(),
            });
        }
        let mut args = [0u8; 168];
        args.copy_from_slice(&payload);
        Ok(args)
    }

    pub fn set_image_path(&self, path: &Path) -> Result<(), Error> {
        self.set_path(Command::SetImagePath, path)
    }

    pub fn set_log_path(&self, path: &Path) -> Result<(), Error> {
        self.set_path(Command::SetLogPath, path)
    }

    pub fn start_hypervisor(&self, single_core: bool, randomize_core: bool) -> Result<(), Error> {
        let request = StartHypervisor {
            single_core: u32::from(single_core),
            randomize_core: u32::from(randomize_core),
        };
        self.execute(Command::StartHypervisor, as_bytes(&request), 0)?;
        Ok(())
    }

    pub fn stop_hypervisor(&self) -> Result<(), Error> {
        self.execute(Command::StopHypervisor, &[], 0)?;
        Ok(())
    }

    pub fn hypercall_ping(
        &self,
        nonce: u64,
        processor: u32,
    ) -> Result<HypercallPingResponse, Error> {
        let request = HypercallPingRequest {
            nonce,
            processor,
            reserved: 0,
        };
        let payload = self.execute(
            Command::HypercallPing,
            as_bytes(&request),
            std::mem::size_of::<HypercallPingResponse>(),
        )?;
        read_struct(&payload)
    }

    pub fn ept_test(&self, tests: u32, iterations: u32) -> Result<EptTestResponse, Error> {
        let request = EptTestRequest {
            tests,
            iterations,
            reserved0: 0,
            reserved1: 0,
        };
        let payload = self.execute(
            Command::EptTest,
            as_bytes(&request),
            std::mem::size_of::<EptTestResponse>(),
        )?;
        read_struct(&payload)
    }

    pub fn hide_self(&self, processor: u32) -> Result<HideSelfResponse, Error> {
        let request = HideSelfRequest {
            processor,
            reserved: 0,
        };
        let payload = self.execute(
            Command::HideSelf,
            as_bytes(&request),
            std::mem::size_of::<HideSelfResponse>(),
        )?;
        read_struct(&payload)
    }

    pub fn runtime_state(&self, processor: u32) -> Result<RuntimeState, Error> {
        let request = RuntimeStateRequest {
            processor,
            reserved: 0,
        };
        let payload = self.execute(
            Command::RuntimeState,
            as_bytes(&request),
            std::mem::size_of::<RuntimeState>(),
        )?;
        read_struct(&payload)
    }

    pub fn vmcall_test(&self, tests: u32, processor: u32) -> Result<VmcallTestResponse, Error> {
        let request = VmcallTestRequest {
            version: VMCALL_TEST_VERSION,
            tests,
            processor,
            reserved: 0,
        };
        let payload = self.execute(
            Command::VmcallTest,
            as_bytes(&request),
            std::mem::size_of::<VmcallTestResponse>(),
        )?;
        read_struct(&payload)
    }

    pub fn read_kernel_image(&self, offset: u32, length: u32) -> Result<Vec<u8>, Error> {
        let request = ReadKernelImageRequest { offset, length };
        let payload = self.execute(
            Command::ReadKernelImage,
            as_bytes(&request),
            length as usize,
        )?;

        if payload.len() != length as usize {
            return Err(Error::TruncatedResponse {
                expected: length as usize,
                actual: payload.len(),
            });
        }

        Ok(payload)
    }

    fn set_path(&self, command: Command, path: &Path) -> Result<(), Error> {
        let encoded = encode_path(path)?;
        let mut request = PathRequest {
            length: (encoded.len() * std::mem::size_of::<u16>()) as u32,
            reserved: 0,
            path: [0; MAX_PATH_CHARS],
        };
        request.path[..encoded.len()].copy_from_slice(&encoded);

        self.execute(command, as_bytes(&request), 0)?;
        Ok(())
    }

    pub fn execute(
        &self,
        command: Command,
        input: &[u8],
        output_length: usize,
    ) -> Result<Vec<u8>, Error> {
        let input_length = u32::try_from(input.len())
            .map_err(|_| Error::InvalidArgument(String::from("input exceeds 4 GiB")))?;
        let output_length = output_length.min(MAX_IOCTL_OUTPUT);
        let output_length_u32 = u32::try_from(output_length)
            .map_err(|_| Error::InvalidArgument(String::from("output exceeds 4 GiB")))?;

        let header = RequestHeader {
            protocol_version: PROTOCOL_VERSION,
            command: command.as_u32(),
            input_length,
            output_length: output_length_u32,
        };

        let mut request = Vec::with_capacity(std::mem::size_of::<RequestHeader>() + input.len());
        request.extend_from_slice(as_bytes(&header));
        request.extend_from_slice(input);

        let request_length = u32::try_from(request.len())
            .map_err(|_| Error::InvalidArgument(String::from("request exceeds 4 GiB")))?;
        let response_length = std::mem::size_of::<ResponseHeader>() + output_length;
        let mut response = vec![0u8; response_length];
        let mut returned = 0u32;

        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                IOCTL_EXECUTE,
                request.as_ptr().cast(),
                request_length,
                response.as_mut_ptr().cast(),
                response_length as u32,
                &mut returned,
                ptr::null_mut(),
            )
        };

        if ok == 0 {
            return Err(Error::Io(io::Error::last_os_error()));
        }

        let returned = returned as usize;
        let header_size = std::mem::size_of::<ResponseHeader>();

        if returned < header_size {
            return Err(Error::TruncatedResponse {
                expected: header_size,
                actual: returned,
            });
        }

        let header: ResponseHeader = read_struct(&response[..returned])?;

        if header.protocol_version != PROTOCOL_VERSION {
            return Err(Error::Protocol {
                expected: PROTOCOL_VERSION,
                actual: header.protocol_version,
            });
        }

        if header.command != command.as_u32() {
            return Err(Error::CommandMismatch {
                expected: command,
                actual: header.command,
            });
        }

        if header.status < 0 {
            return Err(Error::Command {
                command,
                status: header.status,
            });
        }

        let payload_length = header.output_length as usize;
        let available = returned - header_size;

        if payload_length > available {
            return Err(Error::TruncatedResponse {
                expected: header_size + payload_length,
                actual: returned,
            });
        }

        Ok(response[header_size..header_size + payload_length].to_vec())
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        if self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

#[derive(Debug)]
pub enum Error {
    Open(io::Error),
    Io(io::Error),
    InvalidArgument(String),
    InvalidPath(String),
    InvalidResponse(String),
    Protocol { expected: u32, actual: u32 },
    CommandMismatch { expected: Command, actual: u32 },
    Command { command: Command, status: i32 },
    TruncatedResponse { expected: usize, actual: usize },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(error) => write!(f, "failed to open {DEVICE_PATH}: {error}"),
            Self::Io(error) => write!(f, "DeviceIoControl failed: {error}"),
            Self::InvalidArgument(message) => write!(f, "invalid argument: {message}"),
            Self::InvalidPath(message) => write!(f, "invalid path: {message}"),
            Self::InvalidResponse(message) => write!(f, "invalid response: {message}"),
            Self::Protocol { expected, actual } => {
                write!(f, "protocol mismatch: expected {expected}, got {actual}")
            }
            Self::CommandMismatch { expected, actual } => write!(
                f,
                "command mismatch: expected {} ({}), got {}",
                expected.name(),
                expected.as_u32(),
                actual
            ),
            Self::Command { command, status } => {
                write!(f, "{} failed: {}", command.name(), ntstatus_message(*status))
            }
            Self::TruncatedResponse { expected, actual } => {
                write!(f, "truncated response: expected {expected} bytes, got {actual}")
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open(error) | Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

fn ntstatus_message(status: i32) -> String {
    let win32 = unsafe { RtlNtStatusToDosError(status) };

    if win32 == 0 {
        return format!("NTSTATUS 0x{status:08X}");
    }

    format!(
        "NTSTATUS 0x{status:08X} ({})",
        io::Error::from_raw_os_error(win32 as i32)
    )
}

fn wide(value: &str) -> Vec<u16> {
    OsStr::new(value).encode_wide().chain(std::iter::once(0)).collect()
}

fn encode_path(path: &Path) -> Result<Vec<u16>, Error> {
    let wide: Vec<u16> = path.as_os_str().encode_wide().collect();

    if wide.is_empty() {
        return Err(Error::InvalidPath(String::from("empty path")));
    }
    if wide.contains(&0) {
        return Err(Error::InvalidPath(String::from("path contains NUL")));
    }
    if wide.len() > MAX_PATH_CHARS {
        return Err(Error::InvalidPath(format!(
            "path exceeds {MAX_PATH_CHARS} UTF-16 code units"
        )));
    }

    Ok(wide)
}

fn as_bytes<T>(value: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((value as *const T).cast::<u8>(), std::mem::size_of::<T>()) }
}

fn read_struct<T: Copy>(bytes: &[u8]) -> Result<T, Error> {
    if bytes.len() < std::mem::size_of::<T>() {
        return Err(Error::TruncatedResponse {
            expected: std::mem::size_of::<T>(),
            actual: bytes.len(),
        });
    }

    Ok(unsafe { ptr::read_unaligned(bytes.as_ptr().cast::<T>()) })
}
