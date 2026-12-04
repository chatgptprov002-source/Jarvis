use super::*;
use std::{ffi::{CStr,CString}, os::unix::ffi::OsStrExt};

pub fn uname() -> (Option<String>, String) {
    unsafe {
        let mut u: libc::utsname = std::mem::zeroed();
        if libc::uname(&mut u) != 0 {return (None,std::env::consts::ARCH.into());}
        (Some(CStr::from_ptr(u.release.as_ptr()).to_string_lossy().into_owned()), CStr::from_ptr(u.machine.as_ptr()).to_string_lossy().into_owned())
    }
}
pub fn account() -> (String,Option<String>) {
    unsafe {
        let uid = libc::geteuid();
        // Bound allocation, no external tools. NSS can consult configured identity providers.
        // To preserve offline operation, avoid NSS and only read the local /etc/passwd on Linux.
        #[cfg(target_os="linux")]
        let name = super::read_bounded("/etc/passwd", 2*1024*1024).ok().and_then(|s| s.lines().find_map(|l| {
            let mut f=l.split(':'); let name=f.next()?; f.next()?; (f.next()?.parse::<u32>().ok()? == uid).then(||name.to_owned())
        }));
        #[cfg(target_os="macos")]
        let name = { let mut pwd: libc::passwd = std::mem::zeroed(); let mut found: *mut libc::passwd = std::ptr::null_mut(); let mut buf = vec![0u8;16384]; if libc::getpwuid_r(uid,&mut pwd,buf.as_mut_ptr().cast(),buf.len(),&mut found) == 0 && !found.is_null() && !pwd.pw_name.is_null() { Some(CStr::from_ptr(pwd.pw_name).to_string_lossy().into_owned()) } else {None} };
        (uid.to_string(),name)
    }
}
pub fn folder_map(mac: bool) -> BTreeMap<String,Folder> {
    let mut map = BTreeMap::new();
    if let Some(b) = directories::BaseDirs::new() {
        for (n,p) in [("home",b.home_dir()),("config",b.config_dir()),("data",b.data_dir()),("local_data",b.data_local_dir()),("cache",b.cache_dir())] {
            add(&mut map,n,Some(p.to_owned()),if mac {"platform_home_convention"} else {"xdg_base_dirs"},!mac || n=="home");
        }
    }
    if let Some(u) = directories::UserDirs::new() {
        for (n,p) in [("desktop",u.desktop_dir()),("downloads",u.download_dir()),("documents",u.document_dir()),("pictures",u.picture_dir()),("music",u.audio_dir()),("videos",u.video_dir()),("public",u.public_dir()),("templates",u.template_dir())] {
            if !mac && p.is_some_and(|p| p == u.home_dir()) {continue;}
            add(&mut map,n,p.map(Path::to_owned),if mac {"macos_standard_directory_convention"} else {"xdg_user_dirs"},!mac);
        }
    }
    add(&mut map,"system_root",Some(PathBuf::from("/")),"native_root",true);
    add(&mut map,"system",Some(PathBuf::from(if mac {"/System"} else {"/usr"})),"platform_standard",true);
    if mac {add(&mut map,"applications",Some(PathBuf::from("/Applications")),"platform_standard",true);}
    map
}
pub fn space(path: &str) -> io::Result<Space> {
    let p = CString::new(Path::new(path).as_os_str().as_bytes()).map_err(|_|err("invalid path"))?;
    unsafe {let mut s: libc::statvfs = std::mem::zeroed(); if libc::statvfs(p.as_ptr(),&mut s) != 0 {return Err(io::Error::last_os_error());}
        let block = if s.f_frsize == 0 {s.f_bsize as u64} else {s.f_frsize as u64};
        Ok(Space{total_bytes:(s.f_blocks as u64).saturating_mul(block),available_to_user_bytes:(s.f_bavail as u64).saturating_mul(block)})}
}

/// Advisory only. No file creation, directory enumeration, or contents read.
pub fn folder_access(path:&str)->Access{
    let Ok(p)=CString::new(Path::new(path).as_os_str().as_bytes()) else{return Access::unknown("invalid_path");};
    match std::fs::symlink_metadata(path){Ok(md) if md.is_dir()&&!md.file_type().is_symlink()=>{},Ok(_)=>return Access::unknown("not_directory_or_symlink"),Err(e)=>return Access::unknown(if e.kind()==io::ErrorKind::PermissionDenied{"metadata_denied"}else{"metadata_unavailable"})}
    let check=|mode|unsafe{let rc=libc::faccessat(libc::AT_FDCWD,p.as_ptr(),mode,libc::AT_EACCESS);if rc==0{Some(true)}else{let e=io::Error::last_os_error();if e.kind()==io::ErrorKind::PermissionDenied||e.raw_os_error()==Some(libc::EROFS){Some(false)}else{None}}};
    Access{status:"advisory_only".into(),list_hint:check(libc::R_OK|libc::X_OK),create_hint:check(libc::W_OK|libc::X_OK)}
}
