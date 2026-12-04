use crate::model::*;
use std::{collections::BTreeMap, fs::File, io::{self, Read}, path::{Path, PathBuf}};

pub trait Platform {
    fn identity() -> Identity;
    fn hardware() -> Hardware;
    fn folders() -> BTreeMap<String, Folder>;
    fn folder(name: &str) -> Option<Folder> { Self::folders().remove(name) }
    fn folder_access(path:&str) -> Access;
    fn mounts() -> io::Result<Vec<Mount>>;
    fn devices() -> io::Result<Vec<Device>>;
    fn resolve_device_hint(_hint:&DeviceHint)->io::Result<Option<Device>>{Err(err("targeted lookup unsupported"))}
    fn space(mount: &Mount) -> io::Result<Space>;
    fn tools(mounts: &[Mount]) -> BTreeMap<String, Tool>;
    fn limitations() -> Vec<String>;
}
#[cfg(all(unix,not(feature="portable-adapter"),feature="native-unix-dirs",any(target_os="linux",target_os="macos")))] mod unix;
#[cfg(all(target_os="linux",not(feature="portable-adapter"),feature="native-unix-dirs"))] mod linux;
#[cfg(all(target_os="linux",not(feature="portable-adapter"),feature="native-unix-dirs"))] pub use linux::{Native, Events};
#[cfg(all(target_os="windows",not(feature="portable-adapter")))] mod windows;
#[cfg(all(target_os="windows",not(feature="portable-adapter")))] pub use windows::{Native, Events};
#[cfg(all(target_os="macos",not(feature="portable-adapter"),feature="native-unix-dirs"))] mod macos;
#[cfg(all(target_os="macos",not(feature="portable-adapter"),feature="native-unix-dirs"))] pub use macos::{Native, Events};
#[cfg(any(feature="portable-adapter",all(any(target_os="linux",target_os="macos"),not(feature="native-unix-dirs")),not(any(target_os="linux",target_os="windows",target_os="macos"))))]
mod portable;
#[cfg(any(feature="portable-adapter",all(any(target_os="linux",target_os="macos"),not(feature="native-unix-dirs")),not(any(target_os="linux",target_os="windows",target_os="macos"))))]
pub use portable::{Native,Events};
#[cfg(any(target_os="linux",target_os="android",feature="portable-adapter",not(any(target_os="windows",target_os="macos"))))]
mod mountinfo;
#[cfg(any(target_os="linux",target_os="android",feature="portable-adapter",not(any(target_os="windows",target_os="macos"))))]
use mountinfo::parse_mountinfo;
#[cfg(all(feature="posix",any(target_os="linux",target_os="android")))]
mod linux_kernel;
pub const ADAPTER:&str=if cfg!(any(feature="portable-adapter",all(any(target_os="linux",target_os="macos"),not(feature="native-unix-dirs")),not(any(target_os="linux",target_os="windows",target_os="macos")))){"portable"}else{"native"};
pub const PROVIDER_LEVEL:&str=if ADAPTER.as_bytes()[0]==b'n'{"native"}else if cfg!(all(unix,feature="posix")){"posix"}else{"std_only"};

pub fn read_bounded(path: impl AsRef<Path>, limit: usize) -> io::Result<String> {
    let mut v = Vec::new(); File::open(path)?.take((limit+1) as u64).read_to_end(&mut v)?;
    if v.len() > limit {return Err(io::Error::new(io::ErrorKind::InvalidData,"input exceeds bound"));}
    String::from_utf8(v).map_err(|e| io::Error::new(io::ErrorKind::InvalidData,e))
}
pub fn text(path: impl AsRef<Path>, max: usize) -> Option<String> { read_bounded(path,max).ok().map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()) }
pub fn add(map: &mut BTreeMap<String,Folder>, name: &str, path: Option<PathBuf>, source: &str, authoritative: bool) {
    if let Some(f) = path.and_then(|p| Folder::new(p,source,authoritative)) { map.insert(name.into(),f); }
}
pub fn cpu_count() -> Option<usize> { std::thread::available_parallelism().ok().map(|n|n.get()) }
pub fn err(msg: &str) -> io::Error { io::Error::new(io::ErrorKind::Other,msg) }
/// Only inspect executable metadata on mount types explicitly eligible for automatic local IO.
/// This is a discovery hint, not proof that an index/server is running or an executable is trusted.
pub fn find_tools(names: &[&str], fixed: &[PathBuf], mounts: &[Mount]) -> BTreeMap<String,Tool> {
    let mut dirs: Vec<PathBuf> = fixed.to_vec();
    if let Some(path) = std::env::var_os("PATH") { dirs.extend(std::env::split_paths(&path).take(128)); }
    let mut result = BTreeMap::new();
    for &name in names {
        for dir in &dirs {
            if !dir.is_absolute() {continue;}
            let path = dir.join(name);
            let mount = mounts.iter().filter(|m| path.starts_with(Path::new(&m.path))).max_by_key(|m| m.path.len());
            #[cfg(windows)]
            let mount = mount.or_else(|| mounts.iter().filter(|m| path.to_string_lossy().to_ascii_lowercase().starts_with(&m.path.to_ascii_lowercase())).max_by_key(|m|m.path.len()));
            if !mount.is_some_and(|m| m.automatic_space_safe) {continue;}
            if let Ok(md) = std::fs::metadata(&path) {
                #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; if md.permissions().mode() & 0o111 == 0 {continue;} }
                if md.is_file() { if let Some(p) = path_string(&path) {result.insert(name.into(), Tool{path:p,status:"candidate_not_executed".into()}); break;} }
            }
        }
    }
    result
}

/// Bounded coalesced device hints; lost events trigger reconciliation.
#[derive(Clone,Debug,PartialEq,Eq,PartialOrd,Ord)]
pub struct DeviceHint{pub category:&'static str,pub key:String,pub id:String}
#[derive(Default,Debug)]
pub struct EventBatch{pub mounts:bool,pub full_devices:bool,pub hints:std::collections::BTreeSet<DeviceHint>}
impl EventBatch{
    pub fn full()->Self{Self{mounts:true,full_devices:true,hints:Default::default()}}
    pub fn has_events(&self)->bool{self.mounts||self.full_devices||!self.hints.is_empty()}
    pub fn push(&mut self,h:DeviceHint){if !self.full_devices{self.hints.insert(h);if self.hints.len()>128{self.hints.clear();self.full_devices=true;}}}
    pub fn merge(&mut self,b:Self){self.mounts|=b.mounts;self.full_devices|=b.full_devices;if self.full_devices{self.hints.clear();}else{for h in b.hints{self.push(h);}}}
}
/// OS-managed callback state. Wakeup must remain valid until the native handle is closed.
#[cfg(any(windows,target_os="macos"))]
pub struct EventState {
    pending: std::sync::Mutex<EventBatch>,
    wake: std::sync::Mutex<Option<extern "C" fn()>>,
}
#[cfg(any(windows,target_os="macos"))]
impl EventState {
    pub fn new()->Self { Self{pending:std::sync::Mutex::new(EventBatch::default()),wake:std::sync::Mutex::new(None)} }
    pub fn notify(&self){self.notify_batch(EventBatch::full());}
    pub fn notify_batch(&self,batch:EventBatch){
        if !batch.has_events(){return;}
        let wake=if let Ok(mut p)=self.pending.lock(){let wake=!p.has_events();p.merge(batch);wake}else{false};
        if wake{self.wakeup();}
    }
    pub fn drain(&self)->EventBatch{self.pending.lock().map(|mut p|std::mem::take(&mut *p)).unwrap_or_else(|_|EventBatch::full())}
    pub fn set_wake(&self,cb:Option<extern "C" fn()>){
        if let Ok(mut wake)=self.wake.lock(){*wake=cb;}
        if cb.is_some()&&self.pending.lock().map(|p|p.has_events()).unwrap_or(true){self.wakeup();}
    }
    fn wakeup(&self) {
        // Keep the callback alive until it returns. It may only enqueue work;
        // calling the handle synchronously would deadlock (documented ABI rule).
        if let Ok(wake)=self.wake.lock(){if let Some(f)=*wake{f();}}
    }
}
