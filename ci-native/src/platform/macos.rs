use super::*;
use std::{ffi::{CStr,c_void,CString},ptr::{null,null_mut},mem::size_of};
fn sysctl(name:&str)->Option<Vec<u8>>{let name=CString::new(name).ok()?;unsafe{let mut n=0usize;if libc::sysctlbyname(name.as_ptr(),null_mut(),&mut n,null_mut(),0)!=0||n==0||n>65536{return None;}let mut b=vec![0u8;n];if libc::sysctlbyname(name.as_ptr(),b.as_mut_ptr().cast(),&mut n,null_mut(),0)!=0||n>b.len(){return None;}b.truncate(n);Some(b)}}
fn sys_text(name:&str)->Option<String>{let mut b=sysctl(name)?;if b.last()==Some(&0){b.pop();}String::from_utf8(b).ok().filter(|s|!s.is_empty())}
fn sys_u64(name:&str)->Option<u64>{let b=sysctl(name)?;match b.len(){4=>Some(u32::from_ne_bytes(b.try_into().ok()?) as u64),8=>Some(u64::from_ne_bytes(b.try_into().ok()?)),_=>None}}
type Cf=*const c_void;
#[link(name="IOKit",kind="framework")]extern "C"{
    fn IOServiceMatching(name:*const libc::c_char)->*mut c_void;
    fn IOServiceGetMatchingService(port:u32,matching:*mut c_void)->u32;
    fn IORegistryEntryCreateCFProperty(entry:u32,key:Cf,allocator:Cf,options:u32)->Cf;
    fn IOObjectRelease(object:u32)->i32;
    fn IOServiceGetMatchingServices(port:u32,matching:*mut c_void,iterator:*mut u32)->i32;
    fn IOIteratorNext(iterator:u32)->u32;
    fn IORegistryEntryGetRegistryEntryID(entry:u32,id:*mut u64)->i32;
    fn IORegistryEntryGetName(entry:u32,name:*mut libc::c_char)->i32;
    fn IORegistryEntryIDMatching(id:u64)->*mut c_void;
    fn IONotificationPortCreate(port:u32)->*mut c_void;
    fn IONotificationPortDestroy(port:*mut c_void);
    fn IONotificationPortSetDispatchQueue(port:*mut c_void,queue:*mut c_void);
    fn IOServiceAddMatchingNotification(port:*mut c_void,kind:*const libc::c_char,matching:*mut c_void,cb:extern "C" fn(*mut c_void,u32),context:*mut c_void,iterator:*mut u32)->i32;
}
#[link(name="CoreFoundation",kind="framework")]extern "C"{
    fn CFStringCreateWithCString(allocator:Cf,s:*const libc::c_char,encoding:u32)->Cf;
    fn CFGetTypeID(obj:Cf)->usize; fn CFStringGetTypeID()->usize;
    fn CFStringGetCString(s:Cf,buf:*mut libc::c_char,n:isize,encoding:u32)->u8;
    fn CFRelease(obj:Cf);
}
fn platform_uuid()->Option<String>{unsafe{let matching=IOServiceMatching(c"IOPlatformExpertDevice".as_ptr());if matching.is_null(){return None;}let service=IOServiceGetMatchingService(0,matching);if service==0{return None;}let key=CFStringCreateWithCString(null(),c"IOPlatformUUID".as_ptr(),0x08000100);if key.is_null(){IOObjectRelease(service);return None;}let v=IORegistryEntryCreateCFProperty(service,key,null(),0);CFRelease(key);IOObjectRelease(service);if v.is_null(){return None;}let mut buf=[0 as libc::c_char;256];let ok=CFGetTypeID(v)==CFStringGetTypeID()&&CFStringGetCString(v,buf.as_mut_ptr(),buf.len() as isize,0x08000100)!=0;let s=if ok{CStr::from_ptr(buf.as_ptr()).to_str().ok().map(str::to_owned)}else{None};CFRelease(v);s}}
// Native Foundation API, no `osascript`/`defaults`/`system_profiler`.
#[link(name="Foundation",kind="framework")]extern "C"{fn NSSearchPathForDirectoriesInDomains(dir:usize,domain:usize,expand:u8)->*mut c_void;}
#[link(name="objc")]extern "C"{fn objc_getClass(name:*const libc::c_char)->*mut c_void;fn sel_registerName(name:*const libc::c_char)->*mut c_void;fn objc_msgSend();fn objc_autoreleasePoolPush()->*mut c_void;fn objc_autoreleasePoolPop(pool:*mut c_void);}
fn foundation_path(name:&str)->Option<Folder>{let (d,domain)=match name{"desktop"=>(12,1),"downloads"=>(15,1),"documents"=>(9,1),"pictures"=>(19,1),"music"=>(18,1),"videos"=>(17,1),"public"=>(21,1),"config"|"data"|"local_data"=>(14,1),"cache"=>(13,1),"applications"=>(1,2),_=>return None};unsafe{
    let pool=objc_autoreleasePoolPush();let result=(||{
        let array=NSSearchPathForDirectoriesInDomains(d,domain,1);if array.is_null(){return None;}
        let count:unsafe extern "C" fn(*mut c_void,*mut c_void)->usize=std::mem::transmute(objc_msgSend as *const ());
        if count(array,sel_registerName(c"count".as_ptr()))==0{return None;}
        let object:unsafe extern "C" fn(*mut c_void,*mut c_void,usize)->*mut c_void=std::mem::transmute(objc_msgSend as *const ());
        let s=object(array,sel_registerName(c"objectAtIndex:".as_ptr()),0);if s.is_null(){return None;}
        let path:unsafe extern "C" fn(*mut c_void,*mut c_void)->*const libc::c_char=std::mem::transmute(objc_msgSend as *const ());let p=path(s,sel_registerName(c"fileSystemRepresentation".as_ptr()));if p.is_null(){return None;}
        Folder::new(PathBuf::from(CStr::from_ptr(p).to_str().ok()?),"NSSearchPathForDirectoriesInDomains",true)
    })();objc_autoreleasePoolPop(pool);result
}}
// Volume identity is corroborating evidence, NOT a macOS installation ID.
#[repr(C)] struct AttrList { bitmapcount:u16,reserved:u16,common:u32,volume:u32,dir:u32,file:u32,fork:u32 }
#[repr(C)] struct VolumeUuid { length:u32, uuid:[u8;16] }
extern "C" {fn getattrlist(path:*const libc::c_char,attrs:*mut AttrList,out:*mut c_void,size:usize,options:libc::c_ulong)->i32;}
fn mac_scope()->Option<String>{unsafe{
    for path in [c"/System/Volumes/Data",c"/"] {
        let mut attrs=AttrList{bitmapcount:5,reserved:0,common:0,volume:0x80040000,dir:0,file:0,fork:0};
        let mut out=VolumeUuid{length:0,uuid:[0;16]};
        if getattrlist(path.as_ptr(),&mut attrs,(&mut out as *mut VolumeUuid).cast(),size_of::<VolumeUuid>(),0)==0&&out.length as usize>=size_of::<VolumeUuid>(){
            let raw=out.uuid.iter().map(|x|format!("{x:02x}")).collect::<Vec<_>>().concat();
            if let Some(uuid)=normalize_uuid(&raw){let home=directories::BaseDirs::new()?;return Some(digest("macos-volume-scope",&format!("{}\0{}",uuid,home.home_dir().to_str()?)));}
        }
    }None
}}
struct IoObject(u32);
impl Drop for IoObject{fn drop(&mut self){if self.0!=0{unsafe{IOObjectRelease(self.0);}}}}
fn entry_hint(entry:u32,category:&'static str)->Option<DeviceHint>{
    let mut id=0u64;if unsafe{IORegistryEntryGetRegistryEntryID(entry,&mut id)}!=0||id==0{return None;}
    let key=id.to_string();Some(DeviceHint{category,id:digest("macos-ioreg-entry",&format!("{category}:{key}")),key})
}
fn entry_device(entry:u32,hint:&DeviceHint)->Device{
    let mut name=[0 as libc::c_char;128];
    let label=if unsafe{IORegistryEntryGetName(entry,name.as_mut_ptr())}==0{let len=name.iter().position(|&b|b==0).unwrap_or(name.len());let bytes:Vec<u8>=name[..len].iter().map(|&b|b as u8).collect();String::from_utf8(bytes).ok().filter(|s|!s.is_empty())}else{None};
    Device{id:hint.id.clone(),category:hint.category.into(),label}
}
fn collect_iokit(class:&CStr,category:&'static str)->io::Result<Vec<Device>>{unsafe{
    let matching=IOServiceMatching(class.as_ptr());if matching.is_null(){return Err(err("IOKit matching unavailable"));}
    let mut iterator=0;let rc=IOServiceGetMatchingServices(0,matching,&mut iterator);let iter=IoObject(iterator);
    if rc!=0||iterator==0{return Err(err("IOKit enumeration failed"));}
    let mut out=Vec::new();for _ in 0..4096{let entry=IoObject(IOIteratorNext(iter.0));if entry.0==0{return Ok(out);}if let Some(h)=entry_hint(entry.0,category){out.push(entry_device(entry.0,&h));}}
    Err(err("IOKit inventory limit reached"))
}}
fn graphics()->Vec<String>{let mut names=collect_iokit(c"IOAccelerator","graphics").unwrap_or_default().into_iter().filter_map(|d|d.label).collect::<Vec<_>>();names.sort();names.dedup();names}
pub struct Native;
impl Platform for Native{
    fn identity()->Identity{let (_,arch)=unix::uname();let (uid,user)=unix::account();let architecture=if sys_u64("hw.optional.arm64")==Some(1){"aarch64".into()}else{arch};
        Identity{os:"macos".into(),version:sys_text("kern.osproductversion").or_else(||sys_text("kern.osrelease")),architecture,hardware:uuid_digest("macos-platform-uuid",platform_uuid()),installation:None,account:Some(digest("macos-euid",&uid)),user,scope:mac_scope()}}
    fn hardware()->Hardware{Hardware{logical_cpus_available:cpu_count(),memory_total_bytes:sys_u64("hw.memsize"),cpu_model:sys_text("machdep.cpu.brand_string"),computer_model:sys_text("hw.model"),graphics:graphics()}}
    fn folders()->BTreeMap<String,Folder>{USER_FOLDERS.iter().filter_map(|n|Self::folder(n).map(|f|(n.to_string(),f))).collect()}
    fn folder(n:&str)->Option<Folder>{match n{"home"=>Folder::new(directories::BaseDirs::new()?.home_dir().to_owned(),"platform_home",true),"system"=>Folder::new(PathBuf::from("/System"),"platform_standard",true),"system_root"=>Folder::new(PathBuf::from("/"),"native_root",true),_=>foundation_path(n)}}
    fn folder_access(path:&str)->Access{unix::folder_access(path)}
    fn mounts()->io::Result<Vec<Mount>>{unsafe{
        let n=libc::getfsstat(null_mut(),0,libc::MNT_NOWAIT);if n<0||n>16384{return Err(err("getfsstat count failed"));}
        let cap=(n as usize+16).min(16384);let mut buf:Vec<libc::statfs>=(0..cap).map(|_|std::mem::zeroed()).collect();
        let got=libc::getfsstat(buf.as_mut_ptr(),(buf.len()*size_of::<libc::statfs>()) as _,libc::MNT_NOWAIT);if got<0||got as usize>=cap{return Err(err("getfsstat topology changed or unavailable"));}
        let mut out=Vec::new();for s in buf.iter().take(got as usize){let path=CStr::from_ptr(s.f_mntonname.as_ptr()).to_str().ok().map(str::to_owned);let Some(path)=path else{continue;};let fs=CStr::from_ptr(s.f_fstypename.as_ptr()).to_string_lossy().into_owned();let source=CStr::from_ptr(s.f_mntfromname.as_ptr()).to_string_lossy();
            let local=s.f_flags as u32 & libc::MNT_LOCAL as u32!=0;let ro=s.f_flags as u32 & libc::MNT_RDONLY as u32!=0;
            if matches!(fs.as_str(),"devfs"|"autofs")&&path!="/"{continue;}
            let fixed=local&&!path.starts_with("/Volumes/")&&matches!(fs.as_str(),"apfs"|"hfs"|"msdos"|"exfat");
            out.push(Mount{id:format!("{source}:{path}"),path,filesystem:Some(fs),kind:if fixed{"local"}else if local{"external_or_unknown"}else{"remote_or_provider"}.into(),read_only:Some(ro),automatic_space_safe:fixed,space_at_inventory:None});}
        out.sort_by(|a,b|(&a.path,&a.id).cmp(&(&b.path,&b.id)));Ok(out)
    }}
    fn devices()->io::Result<Vec<Device>>{
        let mut out=collect_iokit(c"IOUSBHostDevice","usb")?;out.extend(collect_iokit(c"IOMedia","storage")?);out.sort_by(|a,b|a.id.cmp(&b.id));out.dedup_by(|a,b|a.id==b.id);Ok(out)
    }
    fn resolve_device_hint(h:&DeviceHint)->io::Result<Option<Device>>{
        if !matches!(h.category,"usb"|"storage"){return Err(err("unknown IOKit category"));}
        let id=h.key.parse::<u64>().map_err(|_|err("invalid registry entry ID"))?;
        if id==0||h.id!=digest("macos-ioreg-entry",&format!("{}:{}",h.category,id)){return Err(err("invalid registry hint"));}
        unsafe{let matching=IORegistryEntryIDMatching(id);if matching.is_null(){return Err(err("IOKit ID matching unavailable"));}let e=IoObject(IOServiceGetMatchingService(0,matching));if e.0==0{Ok(None)}else{Ok(Some(entry_device(e.0,h)))}}
    }
    fn space(m:&Mount)->io::Result<Space>{if !m.automatic_space_safe && !(m.kind=="external_or_unknown"&&m.filesystem.as_deref().is_some_and(|fs|matches!(fs,"apfs"|"hfs"|"msdos"|"exfat"))){return Err(err("capacity deferred for non-local or unknown mount"));}unix::space(&m.path)}
    fn tools(mounts:&[Mount])->BTreeMap<String,Tool>{find_tools(&["mdfind","mdls","locate","rg","fd"],&[PathBuf::from("/usr/bin"),PathBuf::from("/opt/homebrew/bin"),PathBuf::from("/usr/local/bin")],mounts)}
    fn limitations()->Vec<String>{vec!["IOPlatformUUID identifies a hardware/platform instance; there is no equivalent independently verified OS installation ID in this adapter; volume UUID and account allow only scoped reuse, not confirmation of OS installation".into(),"Foundation standard paths do not enumerate Finder aliases or arbitrary cloud folders".into(),"IOKit exposes USB/media entries and accelerator registry labels, not verified GPU marketing names or VRAM; phone file-provider access and full application catalog are not implemented".into(),"TCC, sandbox and actual filesystem permissions apply at operation time".into()]}
}
// Native Disk Arbitration callbacks use a system-managed GCD queue. No owned worker thread.
#[link(name="DiskArbitration",kind="framework")]extern "C"{
    fn DASessionCreate(allocator:Cf)->Cf;
    fn DASessionSetDispatchQueue(session:Cf,queue:*mut c_void);
    fn DARegisterDiskAppearedCallback(session:Cf,matching:Cf,callback:extern "C" fn(Cf,*mut c_void),context:*mut c_void);
    fn DARegisterDiskDisappearedCallback(session:Cf,matching:Cf,callback:extern "C" fn(Cf,*mut c_void),context:*mut c_void);
    fn DAUnregisterCallback(session:Cf,callback:*const c_void,context:*mut c_void);
}
#[link(name="System")]extern "C"{fn dispatch_queue_create(label:*const libc::c_char,attr:*const c_void)->*mut c_void;fn dispatch_sync_f(queue:*mut c_void,ctx:*mut c_void,callback:extern "C" fn(*mut c_void));fn dispatch_release(obj:*mut c_void);}
extern "C" fn changed(_:Cf,ctx:*mut c_void){if !ctx.is_null(){unsafe{(&*(ctx as *const EventState)).notify_batch(EventBatch{mounts:true,..Default::default()});}}}
extern "C" fn barrier(_: *mut c_void){}
fn drain_iterator(iterator:u32,category:&'static str)->EventBatch{
    let mut b=EventBatch{mounts:category=="storage",..Default::default()};
    loop{let e=IoObject(unsafe{IOIteratorNext(iterator)});if e.0==0{break;}if let Some(h)=entry_hint(e.0,category){b.push(h);}else{b.full_devices=true;b.hints.clear();}}
    b
}
extern "C" fn usb_changed(ctx:*mut c_void,iterator:u32){let b=drain_iterator(iterator,"usb");if !ctx.is_null(){unsafe{(&*(ctx as *const EventState)).notify_batch(b);}}}
extern "C" fn media_changed(ctx:*mut c_void,iterator:u32){let b=drain_iterator(iterator,"storage");if !ctx.is_null(){unsafe{(&*(ctx as *const EventState)).notify_batch(b);}}}
pub struct Events{session:usize,queue:usize,port:usize,iterators:Vec<IoObject>,dirty:Box<EventState>}
impl Events{
    pub fn new()->io::Result<Self>{unsafe{
        let s=DASessionCreate(null());if s.is_null(){return Err(err("DASessionCreate failed"));}
        let q=dispatch_queue_create(c"jarvis.device.events".as_ptr(),null());if q.is_null(){CFRelease(s);return Err(err("dispatch_queue_create failed"));}
        let port=IONotificationPortCreate(0);if port.is_null(){CFRelease(s);dispatch_release(q);return Err(err("IOKit notification port unavailable"));}
        let mut dirty=Box::new(EventState::new());let p=(&mut *dirty as *mut EventState).cast();let mut iterators=Vec::new();
        for (class,category,cb) in [(c"IOUSBHostDevice","usb",usb_changed as extern "C" fn(*mut c_void,u32)),(c"IOMedia","storage",media_changed as extern "C" fn(*mut c_void,u32))]{
            for kind in [c"IOServiceFirstMatch",c"IOServiceTerminate"]{
                let matching=IOServiceMatching(class.as_ptr());let mut iterator=0;
                if matching.is_null()||IOServiceAddMatchingNotification(port,kind.as_ptr(),matching,cb,p,&mut iterator)!=0||iterator==0{
                    if iterator!=0{IOObjectRelease(iterator);}drop(iterators);IONotificationPortDestroy(port);CFRelease(s);dispatch_release(q);return Err(err("IOKit event registration failed"));
                }
                let iter=IoObject(iterator);let _=drain_iterator(iter.0,category);iterators.push(iter);
            }
        }
        DARegisterDiskAppearedCallback(s,null(),changed,p);DARegisterDiskDisappearedCallback(s,null(),changed,p);
        IONotificationPortSetDispatchQueue(port,q);DASessionSetDispatchQueue(s,q);
        Ok(Self{session:s as usize,queue:q as usize,port:port as usize,iterators,dirty})
    }}
    pub fn fd(&self)->i64{-1}
    pub fn set_wake(&self,cb:Option<extern "C" fn()>){self.dirty.set_wake(cb)}
    pub fn drain(&mut self)->EventBatch{self.dirty.drain()}
}
impl Drop for Events{fn drop(&mut self){self.dirty.set_wake(None);unsafe{
    let s=self.session as Cf;let q=self.queue as *mut c_void;let port=self.port as *mut c_void;let p=(&mut *self.dirty as *mut EventState).cast();
    DAUnregisterCallback(s,changed as *const c_void,p);DASessionSetDispatchQueue(s,null_mut());IONotificationPortSetDispatchQueue(port,null_mut());
    dispatch_sync_f(q,null_mut(),barrier);self.iterators.clear();IONotificationPortDestroy(port);CFRelease(s);dispatch_release(q);
}}}
