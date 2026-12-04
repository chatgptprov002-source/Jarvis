//! In-process, read-only OS discovery plus a local, non-authoritative profile.
pub mod model;
mod platform;
#[cfg(any(windows,all(feature="posix",any(target_os="linux",target_os="android",target_os="macos",target_os="freebsd",target_os="openbsd",target_os="netbsd",target_os="dragonfly"))))]
mod store;
#[cfg(not(any(windows,all(feature="posix",any(target_os="linux",target_os="android",target_os="macos",target_os="freebsd",target_os="openbsd",target_os="netbsd",target_os="dragonfly")))))]
mod store {
    use super::*;
    pub struct Store;
    impl Store{
        fn unavailable()->io::Error{io::Error::new(io::ErrorKind::Unsupported,"secure persistent storage provider unavailable")}
        pub fn new(_: &Path,_:&[Mount])->io::Result<Self>{Err(Self::unavailable())}
        pub fn load(&self)->io::Result<Profile>{Err(Self::unavailable())}
        pub fn save(&self,_:&Profile)->io::Result<()>{Err(Self::unavailable())}
    }
}
use model::*;
use platform::{Native,Platform,Events,DeviceHint};
use serde_json::{json,Value};
use std::{collections::BTreeMap,path::{Path,PathBuf},io,time::Instant,sync::Mutex,ffi::{CStr,CString,c_char}};

pub struct Engine {
    pub profile:Profile,
    pub startup_status:String,
    pub identity_us:u128,
    pub startup_us:u128,
    store:Option<store::Store>,
    storage_status:String,
    events:Option<Events>,
    event_status:String,
    mount_status:String,
    device_status:String,
    dirty:bool,
    // User-facing read results do not treat saved inventory as a permission grant.
}
impl Engine{
    pub fn default_state()->io::Result<PathBuf>{
        if let Some(v)=std::env::var_os("JARVIS_STATE_DIR").filter(|v|!v.is_empty()){let p=PathBuf::from(v);if p.is_absolute(){return Ok(p);}return Err(platform::err("JARVIS_STATE_DIR must be absolute for standalone Rust"));}
        let home=Native::folder("home").ok_or_else(||platform::err("user home unavailable"))?;Ok(PathBuf::from(home.path).join(".jarvis"))
    }
    pub fn open(state:&Path,listen:bool)->Self{
        let start=Instant::now();let identity=Native::identity();let identity_us=start.elapsed().as_micros();
        // Subscribe before inventory so arrivals during discovery can be reconciled later.
        let (events,event_status)=if listen{match Events::new(){Ok(e)=>(Some(e),"subscribed".into()),Err(e)=>(None,format!("unavailable: {}",e.kind()))}}else{(None,"disabled".into())};
        // Reuse the same observed mount table for locality checks and fresh inventory.
        let initial_mounts=Native::mounts();
        let (store,mut storage_status)=match initial_mounts.as_ref().map_err(|e|io::Error::from(e.kind())).and_then(|m|store::Store::new(state,m)){
            Ok(s)=>(Some(s),"available".into()),Err(e)=>(None,format!("unavailable: {}",e.kind()))
        };
        let mut startup_status="new_profile".to_owned();let mut future=false;
        let loaded=store.as_ref().and_then(|s|match s.load(){Ok(p)=>Some(p),Err(e) if e.kind()==io::ErrorKind::NotFound=>None,Err(e) if e.kind()==io::ErrorKind::Unsupported=>{future=true;None},Err(e)=>{startup_status="cache_unreadable".into();storage_status=format!("load failed: {}",e.kind());None}});
        // Never overwrite a cache produced by a future schema. It may be restored by a later version.
        let future=future||loaded.as_ref().is_some_and(|p|p.schema>SCHEMA);
        let store=if future{storage_status="future schema: memory-only".into();None}else{store};
        let strong=loaded.as_ref().is_some_and(|p|p.schema==SCHEMA&&identity.same_environment(&p.identity));
        let scoped=loaded.as_ref().is_some_and(|p|p.schema==SCHEMA&&(identity.same_linux_scope(&p.identity)||identity.same_macos_scope(&p.identity)));
        let reusable=strong||scoped;
        let mut mount_status="not_checked_this_session".to_owned();let mut device_status=mount_status.clone();
        let mut write_needed=false;
        let profile=if reusable{
            let mut p=loaded.expect("checked above");startup_status=if strong{"reused"}else if identity.os=="macos"{"scoped_reuse_installation_unverified"}else{"scoped_reuse_hardware_unverified"}.into();
            let version_changed=p.identity.version!=identity.version;
            // macOS scoped identity includes hardware UUID; Linux's scoped identity does not.
            if (scoped&&identity.os=="linux")||version_changed {
                let h=Native::hardware();if p.hardware!=h{p.hardware=h;write_needed=true;}
            }
            if version_changed {startup_status=if strong{"os_version_updated"}else{"scoped_os_version_updated"}.into();write_needed=true;}
            let limitations=Native::limitations();if p.limitations!=limitations{p.limitations=limitations;write_needed=true;}
            if p.identity!=identity{p.identity=identity;write_needed=true;}
            p
        }else{
            if future{startup_status="future_schema_memory_only".into();}
            else if !identity.complete(){startup_status="identity_incomplete_rebuilt".into();}
            else if loaded.is_some(){startup_status="identity_or_schema_changed_rebuilt".into();}
            let mut mounts=match initial_mounts{Ok(v)=>{mount_status="observed".into();v},Err(_)=>{mount_status="unavailable".into();vec![]}};
            for m in &mut mounts{if m.automatic_space_safe{m.space_at_inventory=Native::space(m).ok();}}
            let devices=match Native::devices(){Ok(v)=>{device_status="observed".into();v},Err(_)=>{device_status="unavailable".into();vec![]}};
            let tools=Native::tools(&mounts);
            let p=Profile{schema:SCHEMA,identity,hardware:Native::hardware(),folders:Native::folders(),mounts,devices,tools,user_roots:BTreeMap::new(),limitations:Native::limitations()};
            // Fresh discovery is never replaced by untrusted old facts. Compare only to avoid redundant writes.
            write_needed=!loaded.as_ref().is_some_and(|old|same_static_inventory(old,&p));
            p
        };
        let mut e=Self{profile,startup_status,identity_us,startup_us:0,store,storage_status,events,event_status,mount_status,device_status,dirty:write_needed};
        e.flush();e.startup_us=start.elapsed().as_micros();e
    }
    fn flush(&mut self){if !self.dirty{return;}if let Some(store)=&self.store{match store.save(&self.profile){Ok(())=>{self.dirty=false;self.storage_status="saved".into()},Err(e)=>self.storage_status=format!("save failed: {}",e.kind())}}else{self.dirty=false;}}
    pub fn set_wake(&self,cb:Option<extern "C" fn()>){if let Some(e)=&self.events{e.set_wake(cb);}}
    pub fn event_fd(&self)->i64{self.events.as_ref().map_or(-1,Events::fd)}
    pub fn snapshot(&self)->Value{json!({"adapter":platform::ADAPTER,"provider_level":platform::PROVIDER_LEVEL,"startup_status":self.startup_status,"identity_us":self.identity_us,"startup_us":self.startup_us,"storage_status":self.storage_status,"event_status":self.event_status,"mount_status":self.mount_status,"device_status":self.device_status,"inventory_is_not_live":true,"profile":self.profile})}
    fn refresh_mounts(&mut self)->io::Result<usize>{
        let mut current=match Native::mounts(){Ok(v)=>v,Err(e)=>{self.mount_status="unavailable".into();return Err(e)}};
        let old=&self.profile.mounts;let mut changes=0;
        for m in &mut current{if let Some(previous)=old.iter().find(|x|x.same_topology(m)){m.space_at_inventory=previous.space_at_inventory.clone();}else{changes+=1;if m.automatic_space_safe{m.space_at_inventory=Native::space(m).ok();}}}
        changes+=old.iter().filter(|x|!current.iter().any(|m|m.same_topology(x))).count();
        if current!=self.profile.mounts{self.profile.mounts=current;self.dirty=true;}
        self.mount_status="observed".into();Ok(changes)
    }
    fn refresh_devices(&mut self)->io::Result<bool>{let current=match Native::devices(){Ok(v)=>v,Err(e)=>{self.device_status="unavailable".into();return Err(e)}};let changed=current!=self.profile.devices;if changed{self.profile.devices=current;self.dirty=true;}self.device_status="observed".into();Ok(changed)}
    fn update_device_hint(&mut self,h:&DeviceHint)->io::Result<bool>{
        let current=Native::resolve_device_hint(h)?;
        let found=self.profile.devices.iter().position(|x|x.id==h.id);
        let changed=match(found,current){
            (Some(i),Some(d))=>{if self.profile.devices[i]==d{false}else{self.profile.devices[i]=d;true}},
            (None,Some(d))=>{self.profile.devices.push(d);true},
            (Some(i),None)=>{self.profile.devices.remove(i);true},
            (None,None)=>false,
        };
        if changed{self.profile.devices.sort_by(|a,b|a.id.cmp(&b.id));self.dirty=true;}
        if self.device_status!="observed"{self.device_status="partially_observed".into();}
        Ok(changed)
    }
    pub fn consume_events(&mut self)->Value{
        let b=self.events.as_mut().map(Events::drain).unwrap_or_default();
        if !b.has_events(){return json!({"event":false,"status":self.event_status});}
        let mounts=if b.mounts{self.refresh_mounts().ok()}else{None};
        let mut full=b.full_devices;let mut targeted=0;let mut changed=false;
        if !full{for h in &b.hints{match self.update_device_hint(h){Ok(c)=>{targeted+=1;changed|=c;},Err(_)=>{full=true;break;}}}}
        let devices=if full{self.refresh_devices().ok().map(|c|c||changed)}else if targeted>0{Some(changed)}else{None};
        self.flush();json!({"event":true,"mount_delta":mounts,"mounts_refreshed":mounts.is_some(),"devices_changed":devices,"devices_refreshed":full&&devices.is_some(),"targeted_device_queries":targeted,"mount_status":self.mount_status,"device_status":self.device_status})
    }
    /// Folder location is refreshed on EVERY explicit semantic lookup; no filesystem traversal.
    pub fn folder(&mut self,name:&str)->Option<Folder>{
        if !USER_FOLDERS.contains(&name){return None;}
        let current=Native::folder(name);
        match &current{Some(f)=>{if self.profile.folders.get(name)!=Some(f){self.profile.folders.insert(name.into(),f.clone());self.dirty=true;}},None=>{if self.profile.folders.remove(name).is_some(){self.dirty=true;}}}
        self.flush();current
    }
    pub fn query(&mut self,op:&str,arg:&str)->Result<Value,String>{
        // Don't touch disk/device APIs for a plain folder or cached snapshot. Event callbacks mark
        // dirty; host can dispatch explicitly, and mounts/devices always reconcile on demand.
        match op{
            "snapshot"=>Ok(self.snapshot()),
            "capabilities"=>Ok(json!({"adapter":platform::ADAPTER,"provider_level":platform::PROVIDER_LEVEL,"process_arch":std::env::consts::ARCH,"os_version_known":self.profile.identity.version.is_some(),"hardware_id_available":self.profile.identity.hardware.is_some(),"installation_id_available":self.profile.identity.installation.is_some(),"account_id_available":self.profile.identity.account.is_some(),"scope_available":self.profile.identity.scope.is_some(),"mount_inventory":self.mount_status,"device_inventory":self.device_status,"events":self.event_status,"storage":self.storage_status,"permission_grant":false})),
            "folder"=>Ok(json!({"folder":self.folder(arg)})),
            "folder_status"=>{
                let Some(f)=self.folder(arg) else{return Ok(json!({"folder":null,"access":Access::unknown("folder_unavailable")}));};
                if self.refresh_mounts().is_err(){return Ok(json!({"folder":f,"access":Access::unknown("mount_inventory_unavailable"),"permission_grant":false}));}
                let p=Path::new(&f.path);let m=self.profile.mounts.iter().filter(|m|p.starts_with(Path::new(&m.path))).max_by_key(|m|m.path.len());
                let access=if m.is_some_and(|m|m.automatic_space_safe){Native::folder_access(&f.path)}else{Access::unknown("remote_or_unclassified_deferred")};
                self.flush();Ok(json!({"folder":f,"access":access,"permission_grant":false}))
            },
            "mounts"=>{let event=self.consume_events();if event.get("mounts_refreshed").and_then(Value::as_bool)!=Some(true){self.refresh_mounts().map_err(|e|e.to_string())?;}self.flush();Ok(json!({"mounts":self.profile.mounts,"space_is_inventory_snapshot":true}))},
            "devices"=>{let event=self.consume_events();if event.get("devices_refreshed").and_then(Value::as_bool)!=Some(true){self.refresh_devices().map_err(|e|e.to_string())?;}self.flush();Ok(json!({"devices":self.profile.devices}))},
            "space"=>{self.refresh_mounts().map_err(|e|e.to_string())?;let m=self.profile.mounts.iter().find(|m|m.path==arg).ok_or("unknown mount; pass the exact current mount path")?;let value=Native::space(m).map_err(|e|e.to_string())?;self.flush();Ok(json!({"path":arg,"space":value,"live":true}))},
            "tools"=>{self.refresh_mounts().map_err(|e|e.to_string())?;let v=Native::tools(&self.profile.mounts);if v!=self.profile.tools{self.profile.tools=v;self.dirty=true;}self.flush();Ok(json!({"tools":self.profile.tools}))},
            "register_root"=>{
                // This operation must only be invoked after explicit user confirmation by the host.
                let (name,path)=arg.split_once('\n').ok_or("expected name followed by newline and an absolute path")?;
                if name.is_empty()||name.len()>128||name.chars().any(char::is_control){return Err("invalid root name".into());}
                if self.profile.user_roots.len()>=128&&!self.profile.user_roots.contains_key(name){return Err("root limit reached".into());}
                let f=Folder::new(PathBuf::from(path),"explicit_user_registration",false).ok_or("invalid absolute path")?;
                // Not an ACL grant, not opened, no automatic recursive scan.
                self.profile.user_roots.insert(name.into(),f);self.dirty=true;self.flush();Ok(json!({"registered":name,"storage_status":self.storage_status}))
            },
            "unregister_root"=>{let found=self.profile.user_roots.remove(arg).is_some();if found{self.dirty=true;self.flush();}Ok(json!({"removed":found}))},
            "hardware"=>{let h=Native::hardware();if self.profile.hardware!=h{self.profile.hardware=h;self.dirty=true;}self.flush();Ok(json!({"hardware":self.profile.hardware}))},
            "events"=>Ok(self.consume_events()),
            _=>Err("unknown operation".into()),
        }
    }
}
fn same_static_inventory(a:&Profile,b:&Profile)->bool{
    a.schema==b.schema&&a.identity==b.identity&&a.hardware==b.hardware&&a.folders==b.folders&&
    a.mounts.len()==b.mounts.len()&&a.mounts.iter().zip(&b.mounts).all(|(x,y)|x.same_topology(y))&&
    a.devices==b.devices&&a.tools==b.tools&&a.user_roots==b.user_roots&&a.limitations==b.limitations
}
// C ABI: no Python runtime or external process required. Handle is owned by caller.
// Each handle has a mutex; freeing while a call is in flight is prohibited by the ABI contract.
#[repr(C)]pub struct Handle(Mutex<Engine>);
fn c_json(v:Value)->*mut c_char{CString::new(v.to_string()).map_or(std::ptr::null_mut(),CString::into_raw)}
fn guarded(f:impl FnOnce()->Result<Value,String>)->*mut c_char{match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)){Ok(Ok(v))=>c_json(json!({"ok":true,"result":v})),Ok(Err(e))=>c_json(json!({"ok":false,"error":e})),Err(_)=>c_json(json!({"ok":false,"error":"native panic contained"}))}}
unsafe fn str_arg<'a>(p:*const c_char)->Result<&'a str,String>{if p.is_null(){return Err("null argument".into());}CStr::from_ptr(p).to_str().map_err(|_|"argument is not UTF-8".into())}
#[no_mangle]pub extern "C" fn jarvis_dp_abi_version()->u32{1}
/// # Safety: state must be null or a valid UTF-8 NUL-terminated C string.
#[no_mangle]pub unsafe extern "C" fn jarvis_dp_open(state:*const c_char,listen:u8)->*mut Handle{
    std::panic::catch_unwind(||{let p=if state.is_null(){Engine::default_state().ok()}else{str_arg(state).ok().map(PathBuf::from)};p.map_or(std::ptr::null_mut(),|p|Box::into_raw(Box::new(Handle(Mutex::new(Engine::open(&p,listen!=0))))))}).unwrap_or(std::ptr::null_mut())
}
/// # Safety: handle must be valid and not concurrently freed, op/arg valid C strings (arg may be null).
#[no_mangle]pub unsafe extern "C" fn jarvis_dp_query(h:*mut Handle,op:*const c_char,arg:*const c_char)->*mut c_char{guarded(||{let h=h.as_ref().ok_or("null handle")?;let op=str_arg(op)?;let arg=if arg.is_null(){""}else{str_arg(arg)?};h.0.lock().map_err(|_|"native lock poisoned")?.query(op,arg)})}
/// # Safety: callback must be thread-safe, must not call this handle synchronously,
/// and must remain alive until close has completed. Passing null disables wakeups.
#[no_mangle]pub unsafe extern "C" fn jarvis_dp_set_wake(h:*mut Handle,cb:Option<extern "C" fn()>)->u8{
    std::panic::catch_unwind(||{if let Some(h)=h.as_ref(){if let Ok(e)=h.0.lock(){e.set_wake(cb);return 1;}}0}).unwrap_or(0)
}
/// # Safety: valid, live handle.
#[no_mangle]pub unsafe extern "C" fn jarvis_dp_event_fd(h:*mut Handle)->i64{std::panic::catch_unwind(||h.as_ref().and_then(|h|h.0.lock().ok().map(|e|e.event_fd())).unwrap_or(-1)).unwrap_or(-1)}
/// # Safety: pointer returned by jarvis_dp_query, not already freed.
#[no_mangle]pub unsafe extern "C" fn jarvis_dp_string_free(p:*mut c_char){if !p.is_null(){drop(CString::from_raw(p));}}
/// # Safety: handle returned by open, no in-flight/concurrent users, not already freed.
#[no_mangle]pub unsafe extern "C" fn jarvis_dp_close(h:*mut Handle){if !h.is_null(){let _=std::panic::catch_unwind(||drop(Box::from_raw(h)));}}

#[cfg(test)]mod tests{
    use super::*;
    fn id()->Identity{Identity{os:"linux".into(),version:Some("1".into()),architecture:"x86_64".into(),hardware:Some("h".into()),installation:Some("i".into()),account:Some("u".into()),user:Some("name".into()),scope:Some("s".into())}}
    #[test]fn uuid_validation(){assert!(normalize_uuid("00000000-0000-0000-0000-000000000000").is_none());assert!(normalize_uuid("fffFFFFF-ffff-ffff-ffff-ffffffffffff").is_none());assert!(normalize_uuid("12345678-1234-1234-1234-123456789abc").is_none());assert_eq!(normalize_uuid("00112233-4455-6677-8899-AABBCCDDEEFF").as_deref(),Some("00112233445566778899aabbccddeeff"));}
    #[test]fn identity_matrix(){let a=id();let mut b=a.clone();assert!(a.same_environment(&b));b.version=Some("2".into());assert!(a.same_environment(&b));b.account=Some("other".into());assert!(!a.same_environment(&b));b=a.clone();b.installation=None;assert!(!a.same_environment(&b));b=a.clone();b.hardware=Some("other".into());assert!(!a.same_environment(&b));b=a.clone();b.scope=None;assert!(!a.same_environment(&b));}
    #[test]fn smbios_bounds(){assert!(smbios_uuid(&[0;7]).is_none());let mut b=vec![0,3,2,0,26,0,0,0,1,24,0,0,0,0,0,0];b.extend([0x33,0x22,0x11,0x00,0x55,0x44,0x77,0x66,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0,0]);assert_eq!(smbios_uuid(&b).as_deref(),Some("00112233445566778899aabbccddeeff"));b[9]=255;assert!(smbios_uuid(&b).is_none());}
}
