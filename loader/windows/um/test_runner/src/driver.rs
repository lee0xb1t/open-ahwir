//! Kernel-driver load/unload helpers for the headless runner.
//!
//! The runner is built with a requireAdministrator manifest. Loading uses the
//! same persisted service-key + NtLoadDriver sequence as the GUI client.

use std::env;
use std::ffi::OsStr;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;

use ntapi::ntioapi::{NtLoadDriver, NtUnloadDriver};
use ntapi::ntrtl::{RtlInitUnicodeString, RtlNtStatusToDosError};
use winapi::shared::ntdef::UNICODE_STRING;
use windows_sys::Win32::Foundation::CloseHandle;
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_WRITE, REG_DWORD, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey,
    RegCreateKeyExW, RegDeleteTreeW, RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

const SERVICES_KEY: &str = r"System\CurrentControlSet\Services";
const SERVICE_KERNEL_DRIVER: u32 = 1;
const ERROR_NOT_ALL_ASSIGNED: i32 = 1300;

pub fn exe_dir() -> PathBuf {
    env::current_exe()
        .ok()
        .and_then(|path| path.parent().map(Path::to_path_buf))
        .or_else(|| env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn default_driver_path() -> PathBuf {
    adjacent_or_cwd("noumen_loader.sys")
}

pub fn default_image_path() -> PathBuf {
    let candidate = adjacent_or_cwd("noumen");

    if candidate.is_file() {
        candidate
    } else if Path::new(r"C:\noumen").is_file() {
        PathBuf::from(r"C:\noumen")
    } else {
        candidate
    }
}

pub fn default_log_path() -> PathBuf {
    exe_dir().join("noumen.log")
}

fn adjacent_or_cwd(name: &str) -> PathBuf {
    let next = exe_dir().join(name);
    if next.is_file() {
        return next;
    }

    let cwd = env::current_dir().unwrap_or_else(|_| PathBuf::from(".")).join(name);
    if cwd.is_file() { cwd } else { next }
}

pub fn service_name_from_path(path: &Path, explicit: &str) -> String {
    if !explicit.trim().is_empty() {
        return explicit.trim().to_owned();
    }

    path.file_stem()
        .map(|name| name.to_string_lossy().trim().to_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| String::from("noumen_loader"))
}

fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

fn normalize_image_path(drv_path: &Path) -> Result<String, String> {
    let absolute: PathBuf = if drv_path.is_absolute() {
        drv_path.to_path_buf()
    } else {
        env::current_dir()
            .map_err(|e| format!("failed to get current directory: {e}"))?
            .join(drv_path)
    };

    let canonical = std::fs::canonicalize(&absolute)
        .map_err(|e| format!("driver file not accessible {}: {e}", absolute.display()))?;

    let text = canonical.to_string_lossy();
    let text = text
        .strip_prefix(r"\\?\UNC\")
        .map(|rest| format!(r"\\{rest}"))
        .or_else(|| text.strip_prefix(r"\\?\").map(str::to_owned))
        .unwrap_or_else(|| text.into_owned());

    Ok(format!(r"\??\{text}"))
}

fn enable_load_driver_privilege() -> Result<(), String> {
    unsafe {
        let mut token = ptr::null_mut();
        if OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        ) == 0
        {
            return Err(format!(
                "OpenProcessToken failed: {}",
                io::Error::last_os_error()
            ));
        }

        let name = wide("SeLoadDriverPrivilege");
        let mut luid = std::mem::zeroed();
        if LookupPrivilegeValueW(ptr::null(), name.as_ptr(), &mut luid) == 0 {
            let error = io::Error::last_os_error();
            CloseHandle(token);
            return Err(format!("LookupPrivilegeValueW failed: {error}"));
        }

        let mut privileges: TOKEN_PRIVILEGES = std::mem::zeroed();
        privileges.PrivilegeCount = 1;
        privileges.Privileges[0].Luid = luid;
        privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

        let ok = AdjustTokenPrivileges(
            token,
            0,
            &privileges,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
        );
        let error = io::Error::last_os_error();
        CloseHandle(token);

        if ok == 0 {
            return Err(format!("AdjustTokenPrivileges failed: {error}"));
        }
        if error.raw_os_error() == Some(ERROR_NOT_ALL_ASSIGNED) {
            return Err(String::from(
                "current process lacks SeLoadDriverPrivilege; run as administrator",
            ));
        }

        Ok(())
    }
}

fn write_service_key(drv_name: &str, image_path: &str) -> Result<(), String> {
    let subkey = wide(&format!(r"{SERVICES_KEY}\{drv_name}"));

    unsafe {
        let mut key: HKEY = ptr::null_mut();
        let mut disposition = 0u32;
        let status = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            subkey.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            ptr::null(),
            &mut key,
            &mut disposition,
        );
        if status != 0 {
            return Err(format!(
                "failed to create HKLM\\{SERVICES_KEY}\\{drv_name}: {}",
                io::Error::from_raw_os_error(status as i32)
            ));
        }

        let value_name = wide("ImagePath");
        let image = wide(image_path);
        let status = RegSetValueExW(
            key,
            value_name.as_ptr(),
            0,
            REG_SZ,
            image.as_ptr().cast(),
            (image.len() * std::mem::size_of::<u16>()) as u32,
        );
        if status != 0 {
            RegCloseKey(key);
            return Err(format!(
                "failed to write ImagePath: {}",
                io::Error::from_raw_os_error(status as i32)
            ));
        }

        let value_name = wide("Type");
        let driver_type = SERVICE_KERNEL_DRIVER;
        let status = RegSetValueExW(
            key,
            value_name.as_ptr(),
            0,
            REG_DWORD,
            (&driver_type as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
        );
        RegCloseKey(key);
        if status != 0 {
            return Err(format!(
                "failed to write Type: {}",
                io::Error::from_raw_os_error(status as i32)
            ));
        }

        Ok(())
    }
}

fn remove_service_key(drv_name: &str) {
    let subkey = wide(&format!(r"{SERVICES_KEY}\{drv_name}"));
    unsafe {
        RegDeleteTreeW(HKEY_LOCAL_MACHINE, subkey.as_ptr());
    }
}

fn nt_error(operation: &str, status: i32) -> String {
    let win32 = unsafe { RtlNtStatusToDosError(status) };
    let message = io::Error::from_raw_os_error(win32 as i32);
    format!("{operation} failed: NTSTATUS 0x{status:08X} ({message})")
}

pub fn nt_load_driver(drv_name: &str, drv_path: &Path) -> Result<(), String> {
    if drv_name.is_empty() {
        return Err(String::from("service name is empty"));
    }

    let image_path = normalize_image_path(drv_path)?;
    enable_load_driver_privilege()?;
    write_service_key(drv_name, &image_path)?;

    let registry_path =
        wide(&format!(r"\Registry\Machine\{SERVICES_KEY}\{drv_name}"));
    let mut service_name: UNICODE_STRING = unsafe { std::mem::zeroed() };
    unsafe {
        RtlInitUnicodeString(&mut service_name, registry_path.as_ptr());
    }

    let status = unsafe { NtLoadDriver(&mut service_name) };
    if status != 0 {
        remove_service_key(drv_name);
        return Err(nt_error("NtLoadDriver", status));
    }

    Ok(())
}

pub fn nt_unload_driver(drv_name: &str) -> Result<(), String> {
    if drv_name.is_empty() {
        return Err(String::from("service name is empty"));
    }

    enable_load_driver_privilege()?;

    let registry_path =
        wide(&format!(r"\Registry\Machine\{SERVICES_KEY}\{drv_name}"));
    let mut service_name: UNICODE_STRING = unsafe { std::mem::zeroed() };
    unsafe {
        RtlInitUnicodeString(&mut service_name, registry_path.as_ptr());
    }

    let status = unsafe { NtUnloadDriver(&mut service_name) };
    remove_service_key(drv_name);

    if status != 0 {
        return Err(nt_error("NtUnloadDriver", status));
    }

    Ok(())
}
