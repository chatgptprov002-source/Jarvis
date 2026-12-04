//! Conservative portable adapter. Unknown facts stay unknown; no subprocesses, polling or guesses.
use super::*;
pub struct Native;

fn unsupported(msg:&str)->io::Error{io::Error::new(io::ErrorKind::Unsupported,msg)}

#[cfg(all(unix,feature="posix"))]
fn unix_identity()->(Option<String>,String,Option<String>,Option<String>){
    use std::ffi::CStr;
    let mut u:libc::utsname=unsafe{std::mem::zeroed()};
    let (version,arch)=if unsafe{libc::uname(&mut u)}==0{
        unsafe{(Some(CStr::from_ptr(u.release.as_ptr()).to_string_lossy().into_owned()),CStr::from_ptr(u.machine.as_ptr()).to_string_lossy().into_owned())}
    }else{(None,std::env::consts::ARCH.into())};
    let uid=unsafe{libc::geteuid()}.to_string();
    // Do not call NSS, which can consult a network identity service.
    let user=read_bounded("/etc/passwd",2*1024*1024).ok().and_then(|s|s.lines().find_map(|line|{
        let mut f=line.split(':');let name=f.next()?;f.next()?;if f.next()?==uid{Some(name.to_owned())}else{None}
    }));
    (version,arch,Some(digest(&format!("{}-euid",std::env::consts::OS),&uid)),user)
}
#[cfg(not(all(unix,feature="posix")))]
fn unix_identity()->(Option<String>,String,Option<String>,Option<String>){(None,std::env::consts::ARCH.into(),None,None)}
#[cfg(all(target_os="android",feature="posix"))]
fn android_release()->Option<String>{
    use std::ffi::CStr;
    let mut buf=[0 as libc::c_char;128];
    let n=unsafe{libc::__system_property_get(b"ro.build.version.release\0".as_ptr().cast(),buf.as_mut_ptr())};
    if n<=0||n as usize>=buf.len(){None}else{Some(unsafe{CStr::from_ptr(buf.as_ptr())}.to_string_lossy().into_owned())}
}
fn configured_home()->Option<PathBuf>{
    #[cfg(windows)] let key="USERPROFILE";
    #[cfg(not(windows))] let key="HOME";
    std::env::var_os(key).map(PathBuf::from).filter(|p|p.is_absolute())
}
fn xdg_path(key:&str)->Option<PathBuf>{std::env::var_os(key).map(PathBuf::from).filter(|p|p.is_absolute())}
impl Platform for Native {
    fn identity()->Identity{
        let (version,architecture,account,user)=unix_identity();
        #[cfg(all(target_os="android",feature="posix"))]
        let version=android_release().map(|v|format!("Android {v}")).or(version);
        Identity{os:std::env::consts::OS.into(),version,architecture,hardware:None,installation:None,account,user,scope:None}
    }
    fn hardware()->Hardware{
        #[allow(unused_mut)] let mut h=Hardware{logical_cpus_available:cpu_count(),..Default::default()};
        // Only probe Linux-kernel interfaces on targets that actually use that ABI.
        if cfg!(all(feature="posix",any(target_os="linux",target_os="android"))){
            h.memory_total_bytes=read_bounded("/proc/meminfo",65536).ok().and_then(|s|s.lines().find_map(|l|l.strip_prefix("MemTotal:").and_then(|v|v.split_whitespace().next()?.parse::<u64>().ok()))).and_then(|v|v.checked_mul(1024));
        }
        h
    }
    fn folders()->BTreeMap<String,Folder>{
        let mut m=BTreeMap::new();
        add(&mut m,"home",configured_home(),"process_environment_home",true);
        // Only explicit XDG configuration; do not invent Downloads or Android shared storage.
        for (n,k) in [("config","XDG_CONFIG_HOME"),("data","XDG_DATA_HOME"),("local_data","XDG_DATA_HOME"),("cache","XDG_CACHE_HOME")]{
            add(&mut m,n,xdg_path(k),"explicit_process_environment",true);
        }
        #[cfg(unix)] add(&mut m,"system_root",Some(PathBuf::from("/")),"unix_namespace_root",true);
        m
    }
    fn folder(name:&str)->Option<Folder>{
        let (path,source)=match name{
            "home"=>(configured_home(),"process_environment_home"),
            "config"=>(xdg_path("XDG_CONFIG_HOME"),"explicit_process_environment"),
            "data"|"local_data"=>(xdg_path("XDG_DATA_HOME"),"explicit_process_environment"),
            "cache"=>(xdg_path("XDG_CACHE_HOME"),"explicit_process_environment"),
            #[cfg(unix)] "system_root"=>(Some(PathBuf::from("/")),"unix_namespace_root"),
            _=>return None,
        };
        Folder::new(path?,source,true)
    }
    fn folder_access(_path:&str)->Access{Access::unknown("portable_permission_check_deferred_to_operation")}
    fn mounts()->io::Result<Vec<Mount>>{
        if cfg!(all(feature="posix",any(target_os="linux",target_os="android"))){
            let mounts=parse_mountinfo(&read_bounded("/proc/self/mountinfo",8*1024*1024)?);
            if mounts.is_empty(){return Err(io::Error::new(io::ErrorKind::InvalidData,"no valid visible mounts"));}
            return Ok(mounts);
        }
        #[cfg(all(feature="posix",any(target_os="freebsd",target_os="openbsd",target_os="netbsd",target_os="dragonfly")))]
        {return bsd_mounts();}
        #[allow(unreachable_code)] Err(unsupported("no verified mount inventory interface"))
    }
    fn devices()->io::Result<Vec<Device>>{
        #[cfg(all(feature="posix",any(target_os="linux",target_os="android")))]
        {return super::linux_kernel::devices();}
        #[allow(unreachable_code)] Err(unsupported("device inventory unavailable in portable adapter"))
    }
    fn resolve_device_hint(h:&DeviceHint)->io::Result<Option<Device>>{
        #[cfg(all(feature="posix",any(target_os="linux",target_os="android")))]
        {return super::linux_kernel::resolve_device_hint(h);}
        #[allow(unreachable_code)] {let _=h;Err(unsupported("device hint provider unavailable"))}
    }
    fn space(m:&Mount)->io::Result<Space>{
        if !m.automatic_space_safe{return Err(unsupported("unclassified or remote mount"));}
        #[cfg(all(feature="posix",any(target_os="linux",target_os="android",target_os="freebsd",target_os="openbsd",target_os="netbsd",target_os="dragonfly")))]
        {
            use std::{ffi::CString,os::unix::ffi::OsStrExt};
            let p=CString::new(Path::new(&m.path).as_os_str().as_bytes()).map_err(|_|err("invalid path"))?;
            let mut s:libc::statvfs=unsafe{std::mem::zeroed()};
            if unsafe{libc::statvfs(p.as_ptr(),&mut s)}!=0{return Err(io::Error::last_os_error());}
            let block=if s.f_frsize==0{s.f_bsize as u64}else{s.f_frsize as u64};
            return Ok(Space{total_bytes:(s.f_blocks as u64).saturating_mul(block),available_to_user_bytes:(s.f_bavail as u64).saturating_mul(block)});
        }
        #[allow(unreachable_code)] Err(unsupported("capacity interface unavailable"))
    }
    fn tools(mounts:&[Mount])->BTreeMap<String,Tool>{find_tools(&["locate","plocate","fd","rg"],&[],mounts)}
    fn limitations()->Vec<String>{vec!["portable adapter; identity describes the process environment, not a verified physical machine".into(),"No hardware or installation identifier inferred; cache reuse requires independent corroboration".into(),"Only explicit environment folders reported; no guessed shared storage or permission grants".into(),"Device events and inventory require an available kernel provider; permission denial or absence is reported; no polling".into(),"Persistent state requires a positively classified local filesystem and supported locking".into()]}
}
#[cfg(all(feature="posix",any(target_os="freebsd",target_os="openbsd",target_os="netbsd",target_os="dragonfly")))]
fn bsd_mounts()->io::Result<Vec<Mount>>{
    use std::ffi::CStr;
    // Own the buffer rather than sharing libc's getmntinfo static buffer with the host process.
    #[cfg(target_os="netbsd")] type Entry=libc::statvfs;
    #[cfg(not(target_os="netbsd"))] type Entry=libc::statfs;
    let list=|p:*mut Entry,bytes:usize|unsafe{
        #[cfg(target_os="netbsd")] {libc::getvfsstat(p,bytes as _,libc::MNT_NOWAIT)}
        #[cfg(not(target_os="netbsd"))] {libc::getfsstat(p,bytes as _,libc::MNT_NOWAIT)}
    };
    let n=list(std::ptr::null_mut(),0);
    if n<=0||n as usize>16368{return Err(err("mount inventory unavailable"));}
    let cap=n as usize+16;
    let mut records:Vec<Entry>=(0..cap).map(|_|unsafe{std::mem::zeroed()}).collect();
    let got=list(records.as_mut_ptr(),cap*std::mem::size_of::<Entry>());
    if got<0||got as usize>=cap{return Err(err("mount topology changed or unavailable"));}
    let mut out=Vec::new();
    for s in records.iter().take(got as usize){
        let field=|v:&[libc::c_char]|{let n=v.iter().position(|&c|c==0)?;let bytes=unsafe{std::slice::from_raw_parts(v.as_ptr().cast::<u8>(),n+1)};CStr::from_bytes_with_nul(bytes).ok()?.to_str().ok().map(str::to_owned)};
        let (Some(path),Some(fs),Some(source))=(field(&s.f_mntonname),field(&s.f_fstypename),field(&s.f_mntfromname))else{continue;};
        if !Path::new(&path).is_absolute(){continue;}
        #[cfg(target_os="netbsd")] let flags=s.f_flag as u64;
        #[cfg(not(target_os="netbsd"))] let flags=s.f_flags as u64;
        // A local kernel flag alone is not a guarantee that a device is fixed.
        let safe=flags&(libc::MNT_LOCAL as u64)!=0 && matches!(fs.as_str(),"ufs"|"ffs"|"zfs"|"ext2fs"|"tmpfs") && !path.starts_with("/mnt/")&&!path.starts_with("/media/");
        out.push(Mount{id:digest("mount",&format!("{path}\0{source}\0{fs}")),path,filesystem:Some(fs),kind:if safe{"local"}else{"unknown"}.into(),read_only:Some(flags&(libc::MNT_RDONLY as u64)!=0),automatic_space_safe:safe,space_at_inventory:None});
    }
    out.sort_by(|a,b|(&a.path,&a.id).cmp(&(&b.path,&b.id)));Ok(out)
}
#[cfg(all(feature="posix",any(target_os="linux",target_os="android")))]
pub use super::linux_kernel::Events;
#[cfg(not(all(feature="posix",any(target_os="linux",target_os="android"))))]
pub struct Events;
#[cfg(not(all(feature="posix",any(target_os="linux",target_os="android"))))]
impl Events{
    pub fn new()->io::Result<Self>{Err(unsupported("no event provider"))}
    pub fn fd(&self)->i64{-1}
    pub fn set_wake(&self,_:Option<extern "C" fn()>){}
    pub fn drain(&mut self)->EventBatch{EventBatch::default()}
}
