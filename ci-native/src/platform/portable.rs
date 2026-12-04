//! Conservative portable adapter. Unknown facts stay unknown; no subprocesses, polling or guesses.
use super::*;
pub struct Native;

fn unsupported(msg:&str)->io::Error{io::Error::new(io::ErrorKind::Unsupported,msg)}

#[cfg(unix)]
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
#[cfg(not(unix))]
fn unix_identity()->(Option<String>,String,Option<String>,Option<String>){(None,std::env::consts::ARCH.into(),None,None)}
#[cfg(target_os="android")]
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
        #[cfg(target_os="android")]
        let version=android_release().map(|v|format!("Android {v}")).or(version);
        Identity{os:std::env::consts::OS.into(),version,architecture,hardware:None,installation:None,account,user,scope:None}
    }
    fn hardware()->Hardware{
        let mut h=Hardware{logical_cpus_available:cpu_count(),..Default::default()};
        // Only probe Linux-kernel interfaces on targets that actually use that ABI.
        if cfg!(any(target_os="linux",target_os="android")){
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
    fn folder_access(_path:&str)->Access{Access::unknown("portable_permission_check_deferred_to_operation")}
    fn mounts()->io::Result<Vec<Mount>>{
        if cfg!(any(target_os="linux",target_os="android")){
            return Ok(parse_mountinfo(&read_bounded("/proc/self/mountinfo",8*1024*1024)?));
        }
        #[cfg(any(target_os="freebsd",target_os="openbsd",target_os="netbsd",target_os="dragonfly"))]
        {return bsd_mounts();}
        #[allow(unreachable_code)] Err(unsupported("no verified mount inventory interface"))
    }
    fn devices()->io::Result<Vec<Device>>{Err(unsupported("device inventory unavailable in portable adapter"))}
    fn space(m:&Mount)->io::Result<Space>{
        if !m.automatic_space_safe{return Err(unsupported("unclassified or remote mount"));}
        #[cfg(any(target_os="linux",target_os="android",target_os="freebsd",target_os="openbsd",target_os="netbsd",target_os="dragonfly"))]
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
    fn limitations()->Vec<String>{vec!["portable adapter; identity describes the process environment, not a verified physical machine".into(),"No hardware or installation identifier inferred; cache reuse requires independent corroboration".into(),"Only explicit environment folders reported; no guessed shared storage or permission grants".into(),"Device events and inventory unavailable; explicit requests return unsupported; no polling".into(),"Persistent state requires a positively classified local filesystem and supported locking".into()]}
}
#[cfg(any(target_os="freebsd",target_os="openbsd",target_os="netbsd",target_os="dragonfly"))]
fn bsd_mounts()->io::Result<Vec<Mount>>{
    use std::ffi::CStr;
    static LOCK:std::sync::Mutex<()>=std::sync::Mutex::new(());
    let _guard=LOCK.lock().map_err(|_|err("mount lock poisoned"))?;
    #[cfg(target_os="netbsd")] let mut ptr:*mut libc::statvfs=std::ptr::null_mut();
    #[cfg(not(target_os="netbsd"))] let mut ptr:*mut libc::statfs=std::ptr::null_mut();
    let n=unsafe{libc::getmntinfo(&mut ptr,libc::MNT_NOWAIT)};
    if n<=0||ptr.is_null()||n as usize>16384{return Err(err("mount inventory unavailable"));}
    let mut out=Vec::new();
    for s in unsafe{std::slice::from_raw_parts(ptr,n as usize)}{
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
pub struct Events;
impl Events{
    pub fn new()->io::Result<Self>{Err(unsupported("no event provider"))}
    pub fn fd(&self)->i64{-1}
    pub fn set_wake(&self,_:Option<extern "C" fn()>){}
    pub fn drain(&mut self)->EventBatch{EventBatch::default()}
}
fn unescape(s:&str)->Option<String>{
    let b=s.as_bytes(); let mut out=Vec::with_capacity(b.len()); let mut i=0;
    while i<b.len(){if b[i]==b'\\' {let x=b.get(i+1..i+4)?; let c=match x {b"040"=>b' ',b"011"=>b'\t',b"012"=>b'\n',b"134"=>b'\\',_=>return None};out.push(c);i+=4;}else{out.push(b[i]);i+=1;}}
    String::from_utf8(out).ok()
}
pub fn parse_mountinfo(data:&str)->Vec<Mount>{
    let mut result=Vec::new();
    for line in data.lines(){
        let Some((left,right))=line.split_once(" - ") else{continue;};
        let a:Vec<_>=left.split_whitespace().collect();let b:Vec<_>=right.split_whitespace().collect();if a.len()<6||b.len()<3{continue;}
        let Some(path)=unescape(a[4]) else{continue;}; if !Path::new(&path).is_absolute(){continue;}
        let fs=b[0];let source=b[1];
        let remote=matches!(fs,"nfs"|"nfs4"|"cifs"|"smb3"|"9p"|"ceph"|"afs"|"glusterfs")||fs.starts_with("fuse")||fs=="autofs";
        let local=matches!(fs,"ext2"|"ext3"|"ext4"|"xfs"|"btrfs"|"zfs"|"f2fs"|"vfat"|"exfat"|"ntfs3"|"hfsplus"|"bcachefs"|"overlay"|"tmpfs");
        let meaningful=path=="/"||source.starts_with("/dev/")||remote||fs=="zfs"||path.starts_with("/media/")||path.starts_with("/mnt/")||path.starts_with("/run/user/")&&fs.starts_with("fuse");
        if !meaningful{continue;}
        // Never automatically touch remote/FUSE/autofs. Removable path hints are conservative.
        let removable=path.starts_with("/media/")||path.starts_with("/run/media/")||path.starts_with("/mnt/");
        let kind=if remote{"remote_or_provider"}else if removable{"removable_or_external"}else if local{"local"}else{"unknown"};
        result.push(Mount{id:format!("{}:{}:{}",a[0],a[2],a[3]),path,filesystem:Some(fs.into()),kind:kind.into(),read_only:Some(a[5].split(',').any(|x|x=="ro")),automatic_space_safe:local&&!remote&&!removable,space_at_inventory:None});
    }
    result.sort_by(|a,b|(&a.path,&a.id).cmp(&(&b.path,&b.id)));result
}
