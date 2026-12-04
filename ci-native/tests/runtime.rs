use jarvis_device_profile::{Engine,model::SCHEMA};
use std::{fs,path::PathBuf,sync::atomic::{AtomicUsize,Ordering}};
static N:AtomicUsize=AtomicUsize::new(0);
struct Temp(PathBuf);
impl Temp{fn new()->Self{let p=std::env::temp_dir().join(format!("jarvis-device-profile-test-{}-{}",std::process::id(),N.fetch_add(1,Ordering::Relaxed)));fs::create_dir(&p).unwrap();{ #[cfg(not(unix))] let p=p; #[cfg(unix)] let p=p.canonicalize().unwrap(); Self(p) }}}
impl Drop for Temp{fn drop(&mut self){let _=fs::remove_dir_all(&self.0);}}
#[test] fn actual_native_discovery_and_reopen(){
    let t=Temp::new();let mut e=Engine::open(&t.0,false);assert_eq!(e.profile.schema,SCHEMA);assert_eq!(e.profile.identity.os,std::env::consts::OS);#[cfg(any(all(unix,feature="posix"),windows))] if !(cfg!(windows)&&cfg!(feature="portable-adapter")){assert!(e.profile.identity.account.is_some());}
    let r=e.query("folder","unknown-test-name").unwrap();assert!(r["folder"].is_null());assert!(e.query("invalid-op","").is_err());
    let file=t.0.join("device-v1/profile.json");
    if !file.is_file(){eprintln!("storage unavailable on temp filesystem");return;}
    let original=fs::read(&file).unwrap();let old=e.profile.identity.clone();drop(e);
    let mut e=Engine::open(&t.0,false);if e.profile.identity.same_environment(&old){assert_eq!(e.startup_status,"reused");assert_eq!(fs::read(&file).unwrap(),original);}
    else if e.profile.identity.same_linux_scope(&old){assert!(e.startup_status.starts_with("scoped_"));}
    let _=e.query("mounts","");let _=e.query("tools","");
}
#[test] fn corrupt_cache_is_never_used(){let t=Temp::new();let e=Engine::open(&t.0,false);let file=t.0.join("device-v1/profile.json");if !file.is_file(){return;}drop(e);fs::write(&file,b"{invalid").unwrap();let e=Engine::open(&t.0,false);assert_ne!(e.startup_status,"reused");assert_ne!(e.startup_status,"scoped_reuse_hardware_unverified");}
#[test] fn future_schema_not_overwritten(){let t=Temp::new();let e=Engine::open(&t.0,false);let file=t.0.join("device-v1/profile.json");if !file.is_file(){return;}drop(e);let future=b"{\"schema\":999,\"format\":\"future\"}";fs::write(&file,future).unwrap();let e=Engine::open(&t.0,false);assert_eq!(e.startup_status,"future_schema_memory_only");assert_eq!(fs::read(&file).unwrap(),future);}
#[test] fn explicit_roots_not_permission_grants(){let t=Temp::new();let mut e=Engine::open(&t.0,false);let p=t.0.join("new-root");let arg=format!("projects\n{}",p.display());e.query("register_root",&arg).unwrap();assert!(!e.profile.user_roots["projects"].authoritative);assert!(!p.exists());assert!(e.query("register_root","bad\nrelative").is_err());e.query("unregister_root","projects").unwrap();assert!(e.profile.user_roots.is_empty());}

#[test]fn real_event_subscription_and_device_query(){
    let t=Temp::new();let mut e=Engine::open(&t.0,true);
    let snapshot=e.query("snapshot","").unwrap();let state=snapshot["event_status"].as_str().unwrap();
    assert!(state=="subscribed"||state.starts_with("unavailable:"));
    if snapshot["adapter"]=="portable"{
        match e.query("devices",""){Ok(v)=>assert!(v["devices"].is_array()),Err(_)=>assert_eq!(e.snapshot()["device_status"],"unavailable")};
        if state.starts_with("unavailable:"){assert_eq!(e.event_fd(),-1);}
    }else{assert!(e.query("devices","").unwrap()["devices"].is_array());}
    assert!(e.query("events","").unwrap()["event"].is_boolean());
}

#[test] fn concurrent_writer_is_memory_only(){
    let t=Temp::new();let mut first=Engine::open(&t.0,false);
    let file=t.0.join("device-v1/profile.json");if !file.is_file(){eprintln!("storage unavailable");return;}
    let arg=format!("first\n{}",t.0.join("first").display());first.query("register_root",&arg).unwrap();
    let before=fs::read(&file).unwrap();
    let mut second=Engine::open(&t.0,false);
    assert!(second.snapshot()["storage_status"].as_str().unwrap().starts_with("unavailable:"));
    second.query("register_root",&format!("second\n{}",t.0.join("second").display())).unwrap();
    assert_eq!(fs::read(&file).unwrap(),before);drop(second);drop(first);
    let third=Engine::open(&t.0,false);assert!(!third.snapshot()["storage_status"].as_str().unwrap().starts_with("unavailable:"));
}
#[cfg(unix)]
#[test] fn redirected_state_is_rejected(){
    use std::os::unix::fs::symlink;
    let t=Temp::new();let target=t.0.join("actual");fs::create_dir(&target).unwrap();
    let alias=t.0.join("alias");symlink(&target,&alias).unwrap();
    let e=Engine::open(&alias.join("nested"),false);
    assert!(e.snapshot()["storage_status"].as_str().unwrap().starts_with("unavailable:"));
    assert!(!target.join("nested").exists());
}

#[test] fn portable_adapter_does_not_invent_facts(){
    let t=Temp::new();let mut e=Engine::open(&t.0,true);let s=e.snapshot();
    if s["adapter"]!="portable"{return;}
    assert!(e.profile.identity.hardware.is_none());assert!(e.profile.identity.installation.is_none());
    assert!(e.query("folder","downloads").unwrap()["folder"].is_null());
    if s["provider_level"]=="std_only"{assert!(e.query("devices","").is_err());assert_eq!(e.event_fd(),-1);}
    let caps=e.query("capabilities","").unwrap();assert_eq!(caps["hardware_id_available"],false);assert_eq!(caps["permission_grant"],false);
    assert!(!e.profile.identity.complete());drop(e);
    let e=Engine::open(&t.0,false);assert!(!e.startup_status.starts_with("reused"));assert!(!e.startup_status.starts_with("scoped_"));
}
