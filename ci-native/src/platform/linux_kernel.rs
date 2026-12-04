//! Linux-kernel capability provider, shared by Linux and Android.
use super::*;
use std::os::fd::{AsRawFd,FromRawFd,OwnedFd};
pub fn devices() -> io::Result<Vec<Device>> {
        let mut out=Vec::new();let mut visible=false;
        for (root,kind) in [("/sys/class/block","block"),("/sys/bus/usb/devices","usb")] {
            let entries=match std::fs::read_dir(root){Ok(x)=>x,Err(e) if e.kind()==io::ErrorKind::NotFound=>continue,Err(e)=>return Err(e)};
            visible=true;
            for item in entries.take(4096) {
                let item=item?; let name=item.file_name(); let Some(name)=name.to_str() else {continue;};
                if kind=="block" && (name.starts_with("loop") || name.starts_with("ram")) {continue;}
                if kind=="usb" && (name.contains(':') || name.starts_with("usb")) {continue;}
                let label=text(item.path().join(if kind=="usb" {"product"} else {"device/model"}),4096);
                out.push(Device{id:format!("{kind}:{name}"),category:kind.into(),label});
            }
        }
        if !visible{return Err(io::Error::new(io::ErrorKind::Unsupported,"no visible sysfs device classes"));}
        out.sort_by(|a,b|a.id.cmp(&b.id)); Ok(out)
    }
pub fn resolve_device_hint(hint:&DeviceHint)->io::Result<Option<Device>>{
        let root=match hint.category{"block"=>"/sys/class/block","usb"=>"/sys/bus/usb/devices",_=>return Err(err("invalid category"))};
        if !valid_device_name(&hint.key)||hint.id!=format!("{}:{}",hint.category,hint.key){return Err(err("invalid hint"));}
        let p=Path::new(root).join(&hint.key);
        match std::fs::metadata(&p){Ok(m) if m.is_dir()=>{},Ok(_)=>return Ok(None),Err(e) if e.kind()==io::ErrorKind::NotFound=>return Ok(None),Err(e)=>return Err(e)}
        let label=text(p.join(if hint.category=="usb"{"product"}else{"device/model"}),4096);
        Ok(Some(Device{id:hint.id.clone(),category:hint.category.into(),label}))
    }
fn valid_device_name(n:&str)->bool{!n.is_empty()&&n.len()<=128&&n!="."&&n!=".."&&n.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_'|b'.'|b':'))}
fn parse_uevent(data:&[u8])->EventBatch{
    fn field<'a>(data:&'a[u8],key:&[u8])->Option<&'a[u8]>{data.split(|&b|b==0).find_map(|f|f.strip_prefix(key))}
    let Some(subsystem)=field(data,b"SUBSYSTEM=")else{return EventBatch::default();};
    let category=match subsystem{b"block"=>"block",b"usb"=>"usb",b"mmc"|b"thunderbolt"=>return EventBatch::full(),_=>return EventBatch::default()};
    let Some(action)=field(data,b"ACTION=")else{return EventBatch::full();};
    if !matches!(action,b"add"|b"remove"|b"change"|b"bind"|b"unbind"){return EventBatch::full();}
    let Some(name)=field(data,b"DEVPATH=").and_then(|v|std::str::from_utf8(v).ok()).and_then(|v|v.rsplit('/').next())else{return EventBatch::full();};
    if !valid_device_name(name){return EventBatch::full();}
    if category=="usb"&&(name.contains(':')||name.starts_with("usb")){return EventBatch::default();}
    if category=="block"&&(name.starts_with("loop")||name.starts_with("ram")){return EventBatch::default();}
    let mut b=EventBatch{mounts:category=="block",..Default::default()};b.push(DeviceHint{category,key:name.into(),id:format!("{category}:{name}")});b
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
    pub fn drain(&mut self)->EventBatch{
        let mut batch=EventBatch::default();let mut buf=[0u8;8192];let mut exhausted=true;
        for _ in 0..64 {unsafe{
            let mut from:libc::sockaddr_nl=std::mem::zeroed();let mut size=std::mem::size_of_val(&from) as libc::socklen_t;
            let n=libc::recvfrom(self.fd.as_raw_fd(),buf.as_mut_ptr().cast(),buf.len(),libc::MSG_DONTWAIT|libc::MSG_TRUNC,(&mut from as *mut libc::sockaddr_nl).cast(),&mut size);
            if n<0 {let e=io::Error::last_os_error();if e.kind()==io::ErrorKind::Interrupted{continue;} if e.kind()!=io::ErrorKind::WouldBlock{batch.merge(EventBatch::full());}exhausted=false;break;}
            if from.nl_pid!=0 {continue;} if n as usize>buf.len(){batch.merge(EventBatch::full());continue;}
            let data=&buf[..n as usize];
            batch.merge(parse_uevent(data));
        }}if exhausted{batch.merge(EventBatch::full());}batch
    }
}
#[cfg(test)]mod event_tests{use super::*;
#[test]fn usb_targeted(){let b=parse_uevent(b"ACTION=add\0DEVPATH=/devices/1-1\0SUBSYSTEM=usb\0");assert!(!b.mounts&&!b.full_devices);assert_eq!(b.hints.iter().next().unwrap().id,"usb:1-1");}
#[test]fn block_targeted(){let b=parse_uevent(b"ACTION=remove\0DEVPATH=/devices/block/sdb/sdb1\0SUBSYSTEM=block\0");assert!(b.mounts&&!b.full_devices);assert_eq!(b.hints.iter().next().unwrap().id,"block:sdb1");}
#[test]fn ignore_unrelated(){assert!(!parse_uevent(b"ACTION=change\0DEVPATH=/devices/net/eth0\0SUBSYSTEM=net\0").has_events());assert!(!parse_uevent(b"ACTION=bind\0DEVPATH=/devices/1-1:1.0\0SUBSYSTEM=usb\0").has_events());}
#[test]fn unknown_event_reconciles(){for d in [b"ACTION=move\0DEVPATH=/devices/sda\0SUBSYSTEM=block\0".as_slice(),b"ACTION=add\0DEVPATH=/devices/..\0SUBSYSTEM=usb\0".as_slice(),b"SUBSYSTEM=thunderbolt\0".as_slice()]{let b=parse_uevent(d);assert!(b.mounts&&b.full_devices&&b.hints.is_empty());}}
}
