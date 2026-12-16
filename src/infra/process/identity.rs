//! 只读核实 Windows 安装登记、文件版本和本地 Authenticode 信任链。
use super::*;
use std::os::windows::ffi::OsStrExt;
use std::ptr;
use windows_sys::Win32::Security::Cryptography::{
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CertGetNameStringW,
};
use windows_sys::Win32::Security::WinTrust::*;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VS_FIXEDFILEINFO, VerQueryValueW,
};
use winreg::{RegKey, enums::*};

pub(super) fn registered_dir() -> Option<PathBuf> {
    let hklm = RegKey::predef(HKEY_LOCAL_MACHINE);
    for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
        let Ok(key) = hklm.open_subkey_with_flags(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\XiaomiPCManager",
            KEY_READ | view,
        ) else {
            continue;
        };
        if let Ok(icon) = key.get_value::<String, _>("DisplayIcon") {
            let path = PathBuf::from(icon.trim().trim_end_matches(",0").trim_matches('"'));
            if path.is_absolute()
                && path.is_file()
                && let Some(dir) = path.parent()
                && dir.join("XiaomiPCManager.exe").is_file()
            {
                return Some(dir.to_owned());
            }
        }
    }
    None
}

fn wide(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain([0]).collect()
}

pub(super) fn version(p: &Path) -> Result<String> {
    let path = wide(p);
    let mut data = ptr::null_mut();
    let mut len = 0;
    // 缓冲区由调用方持有，根块的 VS_FIXEDFILEINFO 在缓冲区释放前复制。
    let info = unsafe {
        let n = GetFileVersionInfoSizeW(path.as_ptr(), ptr::null_mut());
        if n == 0 || n > 4 * 1024 * 1024 {
            bail!("找不到有效文件版本：{}", p.display())
        }
        let mut buf = vec![0u8; n as usize];
        if GetFileVersionInfoW(path.as_ptr(), 0, n, buf.as_mut_ptr().cast()) == 0
            || VerQueryValueW(
                buf.as_ptr().cast(),
                windows_sys::core::w!("\\"),
                &mut data,
                &mut len,
            ) == 0
            || data.is_null()
            || (len as usize) < size_of::<VS_FIXEDFILEINFO>()
        {
            bail!("读取文件版本失败")
        }
        data.cast::<VS_FIXEDFILEINFO>().read_unaligned()
    };
    if info.dwSignature != 0xfeef04bd {
        bail!("版本资源格式异常")
    }
    let (a, b) = (info.dwFileVersionMS, info.dwFileVersionLS);
    Ok(format!(
        "{}.{}.{}.{}",
        a >> 16,
        a & 65535,
        b >> 16,
        b & 65535
    ))
}

pub(super) fn verify_publisher(p: &Path) -> Result<()> {
    let name = wide(p);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: name.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut display = [0u16; 256];
    // 验签和证书读取共用同一个 WinTrust 状态。无论成功或失败都执行 CLOSE。
    let (status, n) = unsafe {
        let status = WinVerifyTrustEx(ptr::null_mut(), &mut action, &mut data);
        let mut n = 0;
        if status == 0 && !data.hWVTStateData.is_null() {
            let chain = WTHelperProvDataFromStateData(data.hWVTStateData);
            if !chain.is_null() {
                let signer = WTHelperGetProvSignerFromChain(chain, 0, 0, 0);
                if !signer.is_null() {
                    let cert = WTHelperGetProvCertFromChain(signer, 0);
                    if !cert.is_null() && !(*cert).pCert.is_null() {
                        n = CertGetNameStringW(
                            (*cert).pCert,
                            CERT_NAME_SIMPLE_DISPLAY_TYPE,
                            0,
                            ptr::null(),
                            display.as_mut_ptr(),
                            display.len() as u32,
                        );
                    }
                }
            }
        }
        data.dwStateAction = WTD_STATEACTION_CLOSE;
        WinVerifyTrustEx(ptr::null_mut(), &mut action, &mut data);
        (status, n as usize)
    };
    if status != 0
        || n == 0
        || n > display.len()
        || String::from_utf16_lossy(&display[..n - 1]) != "北京小米智能科技有限公司"
    {
        bail!(
            "未能离线验证小米发布者签名：{} (0x{status:08x})，拒绝系统操作",
            p.display()
        )
    }
    Ok(())
}
