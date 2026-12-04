use super::*;
use std::{os::unix::fs::MetadataExt, path::Path};
pub use super::linux_kernel::Events;
pub struct Native;

fn release(kernel: Option<String>) -> Option<String> {
    let s=read_bounded("/etc/os-release",65536).or_else(|_|read_bounded("/usr/lib/os-release",65536)).unwrap_or_default();
    let value=|name:&str| s.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix('=')).map(|v|v.trim_matches('"').trim_matches('\'').to_owned());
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
        let (uid,user)=unix::account(); let (kernel,architecture)=unix::uname();
        Identity {os:"linux".into(),version:release(kernel),architecture,hardware:uuid_digest("linux-dmi",raw),installation:uuid_digest("linux-machine-id",mid),account:Some(digest("linux-euid",&uid)),user,scope:scope()}
    }
    fn hardware() -> Hardware {
        let ram=read_bounded("/proc/meminfo",65536).ok().and_then(|s|s.lines().find_map(|l|l.strip_prefix("MemTotal:").and_then(|v|v.split_whitespace().next()?.parse::<u64>().ok())).map(|n|n.saturating_mul(1024)));
        let cpu=read_bounded("/proc/cpuinfo",4*1024*1024).ok().and_then(|s|s.lines().find_map(|l|{let (k,v)=l.split_once(':')?; matches!(k.trim(),"model name"|"Hardware").then(||v.trim().to_owned())}));
        Hardware {logical_cpus_available:cpu_count(),memory_total_bytes:ram,cpu_model:cpu,computer_model:text("/sys/class/dmi/id/product_name",4096),graphics:graphics()}
    }
    fn folders() -> BTreeMap<String,Folder> {unix::folder_map(false)}
    fn folder_access(path:&str)->Access{unix::folder_access(path)}
    fn mounts() -> io::Result<Vec<Mount>> {Ok(parse_mountinfo(&read_bounded("/proc/self/mountinfo",8*1024*1024)?))}
    fn devices()->io::Result<Vec<Device>>{super::linux_kernel::devices()}
    fn resolve_device_hint(hint:&DeviceHint)->io::Result<Option<Device>>{super::linux_kernel::resolve_device_hint(hint)}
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
#[cfg(test)] mod tests{use super::*;#[test] fn mounts(){let m=parse_mountinfo("1 0 8:1 / / rw - ext4 /dev/sda1 rw\n2 1 0:1 / /mnt/My\\040Disk rw - nfs server:/a rw\n3 1 0:2 / /proc rw - proc proc rw\n");assert_eq!(m.len(),2);assert!(m[0].automatic_space_safe);assert_eq!(m[1].path,"/mnt/My Disk");assert!(!m[1].automatic_space_safe);}}

