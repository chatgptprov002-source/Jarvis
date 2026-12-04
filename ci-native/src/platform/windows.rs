use super::*;
use std::{ffi::c_void,mem::{size_of,zeroed},ptr::{null,null_mut}};
type Handle=*mut c_void;
#[repr(C)] struct Guid {d1:u32,d2:u16,d3:u16,d4:[u8;8]}
fn guid(s:&str)->Option<Guid>{let b=normalize_uuid(s)?;let n=u128::from_str_radix(&b,16).ok()?;Some(Guid{d1:(n>>96) as u32,d2:(n>>80) as u16,d3:(n>>64) as u16,d4:(n as u64).to_be_bytes()})}
#[repr(C)] struct Version {size:u32,major:u32,minor:u32,build:u32,platform:u32,csd:[u16;128]}
#[repr(C)] struct SystemInfo {arch:u16,reserved:u16,page_size:u32,min:*mut c_void,max:*mut c_void,mask:usize,processors:u32,kind:u32,granularity:u32,level:u16,revision:u16}
#[repr(C)] struct MemoryStatus {length:u32,load:u32,total:u64,available:u64,page_total:u64,page_available:u64,virtual_total:u64,virtual_available:u64,extended:u64}
#[link(name="kernel32")] extern "system" {
    fn GetSystemFirmwareTable(provider:u32,id:u32,buf:*mut c_void,len:u32)->u32;
    fn GetCurrentProcess()->Handle; fn CloseHandle(h:Handle)->i32; fn LocalFree(h:Handle)->Handle;
    fn GetNativeSystemInfo(s:*mut SystemInfo); fn GlobalMemoryStatusEx(s:*mut MemoryStatus)->i32;
    fn GetWindowsDirectoryW(buf:*mut u16,size:u32)->u32;fn GetSystemDirectoryW(buf:*mut u16,size:u32)->u32;
    fn GetLogicalDrives()->u32; fn GetDriveTypeW(root:*const u16)->u32;
    fn GetVolumeInformationW(root:*const u16,label:*mut u16,label_size:u32,serial:*mut u32,max_component:*mut u32,flags:*mut u32,filesystem:*mut u16,filesystem_size:u32)->i32;
    fn GetDiskFreeSpaceExW(path:*const u16,available:*mut u64,total:*mut u64,free:*mut u64)->i32;
    fn FindFirstVolumeW(name:*mut u16,size:u32)->Handle; fn FindNextVolumeW(h:Handle,name:*mut u16,size:u32)->i32; fn FindVolumeClose(h:Handle)->i32;
    fn GetVolumePathNamesForVolumeNameW(name:*const u16,paths:*mut u16,len:u32,needed:*mut u32)->i32;
    fn GetVolumeNameForVolumeMountPointW(path:*const u16,name:*mut u16,len:u32)->i32;
    fn GetLastError()->u32;
    fn GetFileAttributesW(path:*const u16)->u32;
    fn CreateFileW(path:*const u16,access:u32,share:u32,security:*const c_void,creation:u32,flags:u32,template:Handle)->Handle;
}
#[link(name="advapi32")] extern "system" {
    fn OpenProcessToken(proc:Handle,access:u32,token:*mut Handle)->i32;
    fn GetTokenInformation(token:Handle,kind:u32,info:*mut c_void,size:u32,needed:*mut u32)->i32;
    fn ConvertSidToStringSidW(sid:*mut c_void,text:*mut *mut u16)->i32;
    fn GetUserNameW(buf:*mut u16,len:*mut u32)->i32;
    fn RegGetValueW(key:Handle,sub:*const u16,value:*const u16,flags:u32,kind:*mut u32,data:*mut c_void,size:*mut u32)->i32;
}
#[link(name="shell32")] extern "system" {fn SHGetKnownFolderPath(id:*const Guid,flags:u32,token:Handle,out:*mut *mut u16)->i32;}
#[link(name="ole32")] extern "system" {fn CoTaskMemFree(p:*mut c_void);}
#[link(name="ntdll")] extern "system" {fn RtlGetVersion(v:*mut Version)->i32;}
#[link(name="cfgmgr32")] extern "system" {
    fn CM_Get_Device_ID_List_SizeW(len:*mut u32,filter:*const u16,flags:u32)->u32;
    fn CM_Get_Device_ID_ListW(filter:*const u16,list:*mut u16,len:u32,flags:u32)->u32;
    fn CM_Register_Notification(filter:*const NotifyFilter,context:*mut c_void,callback:extern "system" fn(Handle,*mut c_void,u32,*const c_void,u32)->u32,out:*mut Handle)->u32;
    fn CM_Unregister_Notification(h:Handle)->u32;
}
fn wide(s:&str)->Vec<u16>{s.encode_utf16().chain(Some(0)).collect()}
fn decode(buf:&[u16])->Option<String>{String::from_utf16(&buf[..buf.iter().position(|&b|b==0).unwrap_or(buf.len())]).ok().filter(|s|!s.is_empty())}
unsafe fn wide_ptr(ptr:*const u16)->Option<String>{if ptr.is_null(){return None;}let mut n=0;while n<32768 && *ptr.add(n)!=0{n+=1;}if n==32768{return None;}decode(std::slice::from_raw_parts(ptr,n))}
struct VolumeHandle(Handle);impl Drop for VolumeHandle{fn drop(&mut self){unsafe{FindVolumeClose(self.0);}}}
struct OwnedHandle(Handle);impl Drop for OwnedHandle{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
fn sid()->Option<String>{unsafe{
    let mut h=null_mut();if OpenProcessToken(GetCurrentProcess(),8,&mut h)==0{return None;}let h=OwnedHandle(h);
    let mut n=0;GetTokenInformation(h.0,1,null_mut(),0,&mut n);if n<(size_of::<usize>()+4) as u32||n>65536{return None;}
    let mut v=vec![0usize;(n as usize).div_ceil(size_of::<usize>())];if GetTokenInformation(h.0,1,v.as_mut_ptr().cast(),n,&mut n)==0{return None;}
    let mut s=null_mut();if ConvertSidToStringSidW(v[0] as *mut c_void,&mut s)==0{return None;}let out=wide_ptr(s);LocalFree(s.cast());out
}}
fn username()->Option<String>{unsafe{let mut b=[0u16;1024];let mut n=b.len() as u32;if GetUserNameW(b.as_mut_ptr(),&mut n)==0{None}else{decode(&b)}}}
fn reg_string(key:Handle,sub:&str,value:&str)->Option<String>{unsafe{
    let sub=wide(sub);let value=wide(value);let mut b=[0u16;2048];let mut n=(b.len()*2) as u32;
    let rc=RegGetValueW(key,sub.as_ptr(),value.as_ptr(),0x00010002,null_mut(),b.as_mut_ptr().cast(),&mut n);
    if rc!=0 || n%2!=0 || n as usize>b.len()*2 {None}else{decode(&b[..n as usize/2])}
}}
fn hklm()->Handle{0x80000002u32 as i32 as isize as Handle}
fn hkcu()->Handle{0x80000001u32 as i32 as isize as Handle}
fn hardware_uuid()->Option<String>{unsafe{
    let tag=u32::from_be_bytes(*b"RSMB");let n=GetSystemFirmwareTable(tag,0,null_mut(),0);if !(8..=16*1024*1024).contains(&n){return None;}
    let mut b=vec![0u8;n as usize];let r=GetSystemFirmwareTable(tag,0,b.as_mut_ptr().cast(),n);if r!=n{return None;}smbios_uuid(&b)
}}
fn system_info()->SystemInfo{unsafe{let mut s=zeroed();GetNativeSystemInfo(&mut s);s}}
fn os_version()->Option<String>{unsafe{let mut v:Version=zeroed();v.size=size_of::<Version>() as u32;if RtlGetVersion(&mut v)<0{None}else{Some(format!("{}.{}.{}",v.major,v.minor,v.build))}}}
fn system_dir(windows:bool)->Option<String>{unsafe{let mut b=[0u16;32768];let n=if windows{GetWindowsDirectoryW(b.as_mut_ptr(),b.len() as u32)}else{GetSystemDirectoryW(b.as_mut_ptr(),b.len() as u32)};if n==0||n as usize>=b.len(){None}else{decode(&b[..n as usize])}}}
fn root_path()->Option<String>{let s=system_dir(true)?;let a=Path::new(&s).ancestors();a.last()?.to_str().map(str::to_owned)}
fn scope()->Option<String>{unsafe{let root=root_path()?;let p=wide(&root);let mut b=[0u16;1024];if GetVolumeNameForVolumeMountPointW(p.as_ptr(),b.as_mut_ptr(),b.len() as u32)==0{return None;}
    let volume=decode(&b)?;let home=known("home")?.path;Some(digest("windows-scope",&format!("{}\0{}",volume.to_ascii_lowercase(),home.to_ascii_lowercase())))}}
fn known(name:&str)->Option<Folder>{
    let id=match name {"home"=>"5e6c858f-0e22-4760-9afe-ea3317b67173","desktop"=>"b4bfcc3a-db2c-424c-b029-7fe99a87c641","downloads"=>"374de290-123f-4565-9164-39c4925e467b","documents"=>"fdd39ad0-238f-46af-adb4-6c85480369c7","pictures"=>"33e28130-4e1e-4676-835a-98395c3bc3bb","music"=>"4bd8d571-6d19-48d3-be97-422220080e43","videos"=>"18989b1d-99b5-455b-841c-ab7c74e4ddfc",
        "public"=>"dfdf76a2-c82a-4d63-906a-5644ac457385","templates"=>"a63293e8-664e-48db-a079-df759e0509f7","config"|"data"=>"3eb685db-65f9-4cf6-a03a-e3ef65729f3d","local_data"|"cache"=>"f1b32785-6fba-4fcf-9d55-7b8e7f157091","applications"=>"905e63b6-c1bf-494e-b29c-65b732d3d21a",_=>return None};
    let g=guid(id)?;unsafe{let mut p=null_mut();let rc=SHGetKnownFolderPath(&g,0x4000,null_mut(),&mut p);let s=if rc>=0{wide_ptr(p)}else{None};if !p.is_null(){CoTaskMemFree(p.cast());}Folder::new(PathBuf::from(s?),"SHGetKnownFolderPath(DONT_VERIFY)",true)}
}
fn multi(buf:&[u16])->Vec<String>{buf.split(|&b|b==0).take_while(|x|!x.is_empty()).filter_map(decode).collect()}
fn volume_paths(volume:&[u16])->Vec<String>{unsafe{let mut b=vec![0u16;1024];let mut n=0;let mut rc=GetVolumePathNamesForVolumeNameW(volume.as_ptr(),b.as_mut_ptr(),b.len() as u32,&mut n);if rc==0&&n>1024&&n<=131072{b.resize(n as usize,0);rc=GetVolumePathNamesForVolumeNameW(volume.as_ptr(),b.as_mut_ptr(),b.len() as u32,&mut n);}if rc==0{vec![]}else{multi(&b)}}}
fn mount(path:String,id:String)->Mount{
    let w=wide(&path);let t=unsafe{GetDriveTypeW(w.as_ptr())};
    let kind=match t{2=>"removable",3=>"fixed",4=>"network",5=>"optical",6=>"ramdisk",_=>"unknown"};
    let (filesystem,read_only)=if t==3||t==6{unsafe{
        let mut fs=[0u16;256];let mut flags=0u32;
        if GetVolumeInformationW(w.as_ptr(),null_mut(),0,null_mut(),null_mut(),&mut flags,fs.as_mut_ptr(),fs.len() as u32)!=0{(decode(&fs),Some(flags&0x00080000!=0))}else{(None,None)}
    }}else{(None,None)};
    Mount{id,path,filesystem,kind:kind.into(),read_only,automatic_space_safe:t==3||t==6,space_at_inventory:None}
}
#[repr(C)] struct DisplayDevice {size:u32,name:[u16;32],description:[u16;128],flags:u32,id:[u16;128],key:[u16;128]}
#[link(name="user32")] extern "system" {fn EnumDisplayDevicesW(device:*const u16,index:u32,info:*mut DisplayDevice,flags:u32)->i32;}
fn graphics()->Vec<String>{unsafe{let mut v=Vec::new();for i in 0..64 {let mut d:DisplayDevice=zeroed();d.size=size_of::<DisplayDevice>() as u32;if EnumDisplayDevicesW(null(),i,&mut d,0)==0{break;}if let Some(name)=decode(&d.description){v.push(name);}}v.sort();v.dedup();v}}
pub struct Native;
impl Platform for Native{
    fn identity()->Identity{let a=system_info().arch;Identity{os:"windows".into(),version:os_version(),architecture:match a{0=>"x86",9=>"x86_64",5=>"arm",12=>"aarch64",_=>"unknown"}.into(),hardware:uuid_digest("windows-smbios",hardware_uuid()),installation:uuid_digest("windows-machineguid",reg_string(hklm(),"SOFTWARE\\Microsoft\\Cryptography","MachineGuid")),account:sid().map(|s|digest("windows-sid",&s)),user:username(),scope:scope()}}
    fn hardware()->Hardware{unsafe{let mut m:MemoryStatus=zeroed();m.length=size_of::<MemoryStatus>() as u32;Hardware{logical_cpus_available:cpu_count(),memory_total_bytes:(GlobalMemoryStatusEx(&mut m)!=0).then_some(m.total),cpu_model:reg_string(hklm(),"HARDWARE\\DESCRIPTION\\System\\CentralProcessor\\0","ProcessorNameString"),computer_model:reg_string(hklm(),"HARDWARE\\DESCRIPTION\\System\\BIOS","SystemProductName"),graphics:graphics()}}}
    fn folders()->BTreeMap<String,Folder>{USER_FOLDERS.iter().filter_map(|n|Self::folder(n).map(|f|(n.to_string(),f))).collect()}
    fn folder(n:&str)->Option<Folder>{match n{"system"=>Folder::new(PathBuf::from(system_dir(true)?),"GetWindowsDirectoryW",true),"system_root"=>Folder::new(PathBuf::from(root_path()?),"GetWindowsDirectoryW root",true),_=>known(n)}}
    fn folder_access(path:&str)->Access{unsafe{
        let p=wide(path);let attrs=GetFileAttributesW(p.as_ptr());if attrs==u32::MAX{return Access::unknown(if GetLastError()==5{"metadata_denied"}else{"metadata_unavailable"});}
        if attrs&0x10==0||attrs&0x400!=0{return Access::unknown("not_directory_or_reparse_point");}
        let check=|access|{let h=CreateFileW(p.as_ptr(),access,7,null(),3,0x02200000,null_mut());if h as isize == -1{if GetLastError()==5{Some(false)}else{None}}else{CloseHandle(h);Some(true)}};
        Access{status:"advisory_only".into(),list_hint:check(1),create_hint:check(2)}
    }}
    fn mounts()->io::Result<Vec<Mount>>{unsafe{
        let mut map=BTreeMap::new();let mut vol=[0u16;1024];let h=FindFirstVolumeW(vol.as_mut_ptr(),vol.len() as u32);
        if h as isize != -1 {
            let h=VolumeHandle(h);
            for _ in 0..4096{if let Some(id)=decode(&vol){for p in volume_paths(&vol){map.insert(p.to_ascii_lowercase(),mount(p,id.clone()));}}vol.fill(0);if FindNextVolumeW(h.0,vol.as_mut_ptr(),vol.len() as u32)==0{let e=GetLastError();if e!=18{return Err(io::Error::from_raw_os_error(e as i32));}break;}}
        }
        let bits=GetLogicalDrives();if bits==0&&map.is_empty(){return Err(io::Error::last_os_error());}
        for i in 0..26{if bits&(1u32<<i)!=0{let p=format!("{}:\\",(b'A'+i as u8) as char);map.entry(p.to_ascii_lowercase()).or_insert_with(||mount(p.clone(),p));}}
        Ok(map.into_values().collect())
    }}
    fn devices()->io::Result<Vec<Device>>{unsafe{let mut n=0;let mut rc=CM_Get_Device_ID_List_SizeW(&mut n,null(),0x100);if rc!=0||n>2*1024*1024{return Err(err("CM_Get_Device_ID_List_SizeW failed"));}let mut b=vec![0u16;n as usize];rc=CM_Get_Device_ID_ListW(null(),b.as_mut_ptr(),n,0x100);if rc!=0{return Err(err("CM_Get_Device_ID_ListW failed"));}
        let mut v=Vec::new();for id in multi(&b){let upper=id.to_ascii_uppercase();let cat=if upper.starts_with("USB\\")||upper.starts_with("USBSTOR\\"){"usb"}else if upper.starts_with("SCSI\\DISK")||upper.starts_with("STORAGE\\"){ "storage" }else if upper.starts_with("SWD\\WPDBUSENUM"){"portable_device"}else{continue;};v.push(Device{id:digest("windows-pnp",&upper),category:cat.into(),label:None});}v.sort_by(|a,b|a.id.cmp(&b.id));Ok(v)
    }}
    fn space(m:&Mount)->io::Result<Space>{if !m.automatic_space_safe && m.kind!="removable"{return Err(err("capacity deferred for remote, optical or unknown drive"));}unsafe{let mut a=0;let mut t=0;let mut f=0;let p=wide(&m.path);if GetDiskFreeSpaceExW(p.as_ptr(),&mut a,&mut t,&mut f)==0{return Err(io::Error::last_os_error());}Ok(Space{total_bytes:t,available_to_user_bytes:a})}}
    fn tools(mounts:&[Mount])->BTreeMap<String,Tool>{let mut fixed=Vec::new();if let Some(p)=system_dir(false){fixed.push(PathBuf::from(p));}if let Some(p)=known("applications"){fixed.push(PathBuf::from(p.path).join("Everything"));}let mut tools=find_tools(&["Everything.exe","es.exe","where.exe","SearchIndexer.exe"],&fixed,mounts);
        for key in [hkcu(),hklm()]{if let Some(p)=reg_string(key,"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\Everything.exe",""){if let Some(parent)=Path::new(&p).parent(){tools.extend(find_tools(&["Everything.exe"],&[parent.to_owned()],mounts));}}}tools}
    fn limitations()->Vec<String>{vec!["SMBIOS and MachineGuid can be cloned; no cryptographic device attestation".into(),"Fixed-volume filesystem and read-only flags are queried; labels and full ACL details are not inventoried; mapped drives and portable device interfaces do not imply filesystem access".into(),"Everything executable detection is not index readiness".into(),"GPU display adapter names only, no VRAM; full application catalog and WPD/MTP file access not implemented".into()]}
}
#[repr(C,align(8))] struct NotifyFilter{size:u32,flags:u32,kind:u32,reserved:u32,union_data:[u16;200]}
extern "system" fn notify(_:Handle,context:*mut c_void,_action:u32,_data:*const c_void,_size:u32)->u32{if !context.is_null(){unsafe{(&*(context as *const EventState)).notify();}}0}
pub struct Events{handle:usize,dirty:Box<EventState>}
impl Events{
    pub fn new()->io::Result<Self>{let mut dirty=Box::new(EventState::new());let filter=NotifyFilter{size:size_of::<NotifyFilter>() as u32,flags:1,kind:0,reserved:0,union_data:[0;200]};let mut h=null_mut();let rc=unsafe{CM_Register_Notification(&filter,(&mut *dirty as *mut EventState).cast(),notify,&mut h)};if rc!=0{return Err(err("CM_Register_Notification failed"));}Ok(Self{handle:h as usize,dirty})}
    pub fn fd(&self)->i64{-1}
    pub fn set_wake(&self,cb:Option<extern "C" fn()>){self.dirty.set_wake(cb)}
    pub fn drain(&mut self)->EventBatch{self.dirty.drain()}
}
impl Drop for Events{fn drop(&mut self){self.dirty.set_wake(None);let rc=unsafe{CM_Unregister_Notification(self.handle as Handle)};if rc!=0{let old=std::mem::replace(&mut self.dirty,Box::new(EventState::new()));std::mem::forget(old);}}}
