use super::*;
use std::{os::unix::fs::MetadataExt, os::fd::{AsRawFd,FromRawFd,OwnedFd}, path::Path};
pub struct Native;

fn release() -> Option<String> {
    let s=read_bounded("/etc/os-release",65536).or_else(|_|read_bounded("/usr/lib/os-release",65536)).unwrap_or_default();
    let value=|name:&str| s.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix('=')).map(|v|v.trim_matches('"').trim_matches('\'').to_owned());
    let (kernel,_)=unix::uname();
    let distro=value("PRETTY_NAME").or_else(||value("VERSION_ID"));
    match (distro,kernel) { (Some(d),Some(k))=>Some(format!("{d}; kernel {k}")), (a,b)=>a.or(b) }
}
fn scope() -> Option<String> {
    // Mount/user namespace identity may change on reboot; use root and stable namespace hints
    // only as corroboration. A cloned snapshot can still duplicate all local evidence.
    let m=std::fs::metadata("/").ok()?;
    let home=std::env::var_os("HOME").map(PathBuf::from)?;
    if !home.is_absolute(){return None;}
    let h=home.to_str()?;
    Some(digest("linux-root-scope",&format!("{}:{}:{h}",m.dev(),m.ino())))
}
impl Platform for Native {
    fn identity() -> Identity {
        let raw = text("/sys/class/dmi/id/product_uuid",256).or_else(||text("/sys/devices/virtual/dmi/id/product_uuid",256));
        let mid = text("/etc/machine-id",256).or_else(||text("/var/lib/dbus/machine-id",256));
        let (uid,user)=unix::account(); let (_,architecture)=unix::uname();
        Identity {os:"linux".into(),version:release(),architecture,hardware:uuid_digest("linux-dmi",raw),installation:uuid_digest("linux-machine-id",mid),account:Some(digest("linux-euid",&uid)),user,scope:scope()}
    }
    fn hardware() -> Hardware {
        let ram=read_bounded("/proc/meminfo",65536).ok().and_then(|s|s.lines().find_map(|l|l.strip_prefix("MemTotal:").and_then(|v|v.split_whitespace().next()?.parse::<u64>().ok())).map(|n|n.saturating_mul(1024)));
        let cpu=read_bounded("/proc/cpuinfo",4*1024*1024).ok().and_then(|s|s.lines().find_map(|l|{let (k,v)=l.split_once(':')?; matches!(k.trim(),"model name"|"Hardware").then(||v.trim().to_owned())}));
        Hardware {logical_cpus_available:cpu_count(),memory_total_bytes:ram,cpu_model:cpu,computer_model:text("/sys/class/dmi/id/product_name",4096),graphics:graphics()}
    }
    fn folders() -> BTreeMap<String,Folder> {unix::folder_map(false)}
    fn folder_access(path:&str)->Access{unix::folder_access(path)}
    fn mounts() -> io::Result<Vec<Mount>> {Ok(parse_mountinfo(&read_bounded("/proc/self/mountinfo",8*1024*1024)?))}
    fn devices() -> io::Result<Vec<Device>> {
        let mut out=Vec::new();
        for (root,kind) in [("/sys/class/block","block"),("/sys/bus/usb/devices","usb")] {
            let entries=match std::fs::read_dir(root){Ok(x)=>x,Err(e) if e.kind()==io::ErrorKind::NotFound=>continue,Err(e)=>return Err(e)};
            for item in entries.take(4096) {
                let item=item?; let name=item.file_name(); let Some(name)=name.to_str() else {continue;};
                if kind=="block" && (name.starts_with("loop") || name.starts_with("ram")) {continue;}
                if kind=="usb" && (name.contains(':') || name.starts_with("usb")) {continue;}
                let label=text(item.path().join(if kind=="usb" {"product"} else {"device/model"}),4096);
                out.push(Device{id:format!("{kind}:{name}"),category:kind.into(),label});
            }
        }
        out.sort_by(|a,b|a.id.cmp(&b.id)); Ok(out)
    }
    fn space(m:&Mount) -> io::Result<Space> {if !m.automatic_space_safe && !(m.kind=="removable_or_external" && m.filesystem.as_deref().is_some_and(|fs|matches!(fs,"ext2"|"ext3"|"ext4"|"xfs"|"btrfs"|"zfs"|"f2fs"|"vfat"|"exfat"|"ntfs3"|"hfsplus"|"bcachefs"))){return Err(err("space query deferred for non-local or risky filesystem"));} unix::space(&m.path)}
    fn tools(mounts:&[Mount])->BTreeMap<String,Tool>{ find_tools(&["locate","plocate","mlocate","fd","fdfind","rg","tracker3","balooctl","balooctl6"],&[PathBuf::from("/usr/bin"),PathBuf::from("/usr/local/bin"),PathBuf::from("/bin")],mounts) }
    fn limitations()->Vec<String>{vec!["DMI UUID can be denied to normal users; scoped cache reuse does not establish physical hardware identity".into(),"Mount and device enumeration is scoped to current namespaces; not proof of physical host identity".into(),"Network, FUSE, removable and unclassified mount capacity is deferred; local statvfs may still block on failing storage".into(),"Permissions must be enforced by OS at use time; XDG paths can be disabled or absent".into(),"GPU discovery reports PCI vendor/device IDs only; GPU VRAM, full application catalog and MTP/GVFS provider support not implemented".into()]}
}
fn graphics()->Vec<String>{
    let mut out=Vec::new();if let Ok(entries)=std::fs::read_dir("/sys/class/drm"){
        for e in entries.flatten().take(128){let name=e.file_name();let Some(n)=name.to_str() else{continue;};if !n.strip_prefix("card").is_some_and(|v|!v.is_empty()&&v.bytes().all(|x|x.is_ascii_digit())){continue;}
            let p=e.path().join("device");if let (Some(v),Some(d))=(text(p.join("vendor"),64),text(p.join("device"),64)){out.push(format!("PCI {v}:{d}"));}
        }
    }out.sort();out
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
/// Netlink receives notifications without a worker, polling timer or external process.
/// Kernel-origin datagrams are hints only. Host may wait on fd(); all relevant reads reconcile anyway.
pub struct Events {fd:OwnedFd}
impl Events {
    pub fn new()->io::Result<Self>{unsafe{
        let fd=libc::socket(libc::AF_NETLINK,libc::SOCK_DGRAM|libc::SOCK_NONBLOCK|libc::SOCK_CLOEXEC,libc::NETLINK_KOBJECT_UEVENT);
        if fd<0{return Err(io::Error::last_os_error());} let fd=OwnedFd::from_raw_fd(fd);
        let mut addr:libc::sockaddr_nl=std::mem::zeroed();addr.nl_family=libc::AF_NETLINK as _;addr.nl_pid=0;addr.nl_groups=1;
        if libc::bind(fd.as_raw_fd(),(&addr as *const libc::sockaddr_nl).cast(),std::mem::size_of_val(&addr) as _)<0{return Err(io::Error::last_os_error());}
        Ok(Self{fd})
    }}
    pub fn fd(&self)->i64{self.fd.as_raw_fd() as i64}
    pub fn set_wake(&self,_:Option<extern "C" fn()>){}
    pub fn drain(&mut self)->bool{
        let mut dirty=false;let mut buf=[0u8;8192];
        for _ in 0..64 {unsafe{
            let mut from:libc::sockaddr_nl=std::mem::zeroed();let mut size=std::mem::size_of_val(&from) as libc::socklen_t;
            let n=libc::recvfrom(self.fd.as_raw_fd(),buf.as_mut_ptr().cast(),buf.len(),libc::MSG_DONTWAIT|libc::MSG_TRUNC,(&mut from as *mut libc::sockaddr_nl).cast(),&mut size);
            if n<0 {let e=io::Error::last_os_error();if e.kind()==io::ErrorKind::Interrupted{continue;} if e.kind()!=io::ErrorKind::WouldBlock{dirty=true;}break;}
            if from.nl_pid!=0 {continue;} if n as usize>buf.len(){dirty=true;continue;}
            let data=&buf[..n as usize];
            if data.split(|&b|b==0).any(|f|[b"SUBSYSTEM=block".as_slice(),b"SUBSYSTEM=usb".as_slice(),b"SUBSYSTEM=mmc".as_slice(),b"SUBSYSTEM=thunderbolt".as_slice()].contains(&f)){dirty=true;}
        }}dirty
    }
}
#[cfg(test)] mod tests{use super::*;#[test] fn mounts(){let m=parse_mountinfo("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:1 / /mnt/My\\040Disk rw - nfs server:/a rw\n3 1 0:2 / /proc rw - proc proc rw\n");assert_eq!(m.len(),2);assert!(m[0].automatic_space_safe);assert_eq!(m[1].path,"/mnt/My Disk");assert!(!m[1].automatic_space_safe);}}
