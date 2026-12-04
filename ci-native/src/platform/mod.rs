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
    fn space(mount: &Mount) -> io::Result<Space>;
    fn tools(mounts: &[Mount]) -> BTreeMap<String, Tool>;
    fn limitations() -> Vec<String>;
}
#[cfg(unix)] mod unix;
#[cfg(target_os="linux")] mod linux;
#[cfg(target_os="linux")] pub use linux::{Native, Events};
#[cfg(target_os="windows")] mod windows;
#[cfg(target_os="windows")] pub use windows::{Native, Events};
#[cfg(target_os="macos")] mod macos;
#[cfg(target_os="macos")] pub use macos::{Native, Events};
#[cfg(not(any(target_os="linux", target_os="windows", target_os="macos")))]
compile_error!("This JARVIS build has no adapter for the selected OS");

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

/// OS-managed callback state. Wakeup must remain valid until the native handle is closed.
#[cfg(any(windows,target_os="macos"))]
pub struct EventState {
    dirty: std::sync::atomic::AtomicBool,
    wake: std::sync::Mutex<Option<extern "C" fn()>>,
}
#[cfg(any(windows,target_os="macos"))]
impl EventState {
    pub fn new()->Self { Self{dirty:std::sync::atomic::AtomicBool::new(false),wake:std::sync::Mutex::new(None)} }
    pub fn notify(&self) {
        use std::sync::atomic::Ordering;
        if !self.dirty.swap(true,Ordering::AcqRel) { self.wakeup(); }
    }
    pub fn drain(&self)->bool { self.dirty.swap(false,std::sync::atomic::Ordering::AcqRel) }
    pub fn set_wake(&self,cb:Option<extern "C" fn()>) {
        use std::sync::atomic::Ordering;
        if let Ok(mut wake)=self.wake.lock(){*wake=cb;}
        if cb.is_some()&&self.dirty.load(Ordering::Acquire){self.wakeup();}
    }
    fn wakeup(&self) {
        // Keep the callback alive until it returns. It may only enqueue work;
        // calling the handle synchronously would deadlock (documented ABI rule).
        if let Ok(wake)=self.wake.lock(){if let Some(f)=*wake{f();}}
    }
}
