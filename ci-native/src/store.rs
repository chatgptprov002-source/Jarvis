use crate::{model::Profile,platform::{err,Native,Platform}};
use std::{fs::{self,File,OpenOptions},io::{self,Write,Read},path::{Path,PathBuf},sync::atomic::{AtomicU64,Ordering}};
const MAX:usize=4*1024*1024;
static COUNTER:AtomicU64=AtomicU64::new(0);
pub struct Store{dir:PathBuf}
fn check_dir(path:&Path)->io::Result<()> {
    let md=fs::symlink_metadata(path)?;if !md.is_dir()||md.file_type().is_symlink(){return Err(err("profile directory is not a real directory"));}
    #[cfg(unix)] {use std::os::unix::fs::MetadataExt;if md.uid()!=unsafe{libc::geteuid()}||md.mode()&0o077!=0{return Err(err("profile directory must be owned by current effective user with mode 0700"));}}
    #[cfg(windows)] {use std::os::windows::fs::MetadataExt;if md.file_attributes()&0x400!=0{return Err(err("profile directory is a reparse point"));}}
    Ok(())
}
impl Store{
    pub fn new(state:&Path)->io::Result<Self>{
        if !state.is_absolute(){return Err(err("state directory must be absolute"));}
        // A portable/cache path on a remote filesystem is not an acceptable local state directory.
        // Mount table lookup does not scan file contents.
        let mounts=Native::mounts()?;
        let mut mount=mounts.iter().filter(|m|state.starts_with(Path::new(&m.path))).max_by_key(|m|m.path.len());
        #[cfg(windows)] { if mount.is_none(){let state_l=state.to_string_lossy().to_ascii_lowercase();mount=mounts.iter().filter(|m|state_l.starts_with(&m.path.to_ascii_lowercase())).max_by_key(|m|m.path.len());} }
        if !mount.is_some_and(|m|m.automatic_space_safe){return Err(err("state directory is not on an identified local fixed filesystem"));}
        fs::create_dir_all(state)?;
        let dir=state.join("device-v1");let mut b=fs::DirBuilder::new();
        #[cfg(unix)] {use std::os::unix::fs::DirBuilderExt;b.mode(0o700);}
        match b.create(&dir){Ok(())=>{},Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>{},Err(e)=>return Err(e)}
        check_dir(&dir)?;Ok(Self{dir})
    }
    pub fn load(&self)->io::Result<Profile>{
        check_dir(&self.dir)?;let p=self.dir.join("profile.json");let mut opt=OpenOptions::new();opt.read(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opt.custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK);}
        #[cfg(windows)]{use std::os::windows::fs::OpenOptionsExt;opt.custom_flags(0x00200000);}
        let f=opt.open(p)?;let md=f.metadata()?;if !md.is_file()||md.len()>MAX as u64{return Err(err("invalid cache file type or size"));}
        #[cfg(unix)]{use std::os::unix::fs::MetadataExt;if md.uid()!=unsafe{libc::geteuid()}||md.mode()&0o077!=0||md.nlink()!=1{return Err(err("cache ownership, permissions or link count invalid"));}}
        #[cfg(windows)]{use std::os::windows::fs::MetadataExt;if md.file_attributes()&0x400!=0{return Err(err("cache file is a reparse point"));}}
        let mut data=Vec::new();f.take((MAX+1) as u64).read_to_end(&mut data)?;if data.len()>MAX{return Err(err("cache exceeds bound"));}
        let value:serde_json::Value=serde_json::from_slice(&data).map_err(|e|io::Error::new(io::ErrorKind::InvalidData,e))?;
        if value.get("schema").and_then(|x|x.as_u64()).is_some_and(|n|n>crate::model::SCHEMA as u64){return Err(io::Error::new(io::ErrorKind::Unsupported,"future schema"));}
        serde_json::from_value(value).map_err(|e|io::Error::new(io::ErrorKind::InvalidData,e))
    }
    pub fn save(&self,p:&Profile)->io::Result<()>{
        check_dir(&self.dir)?;let data=serde_json::to_vec(p).map_err(|e|io::Error::new(io::ErrorKind::InvalidData,e))?;
        if data.len()>MAX{return Err(err("profile exceeds size bound"));}
        let mut opt=OpenOptions::new();opt.write(true).create_new(true);
        #[cfg(unix)]{use std::os::unix::fs::OpenOptionsExt;opt.mode(0o600);}
        let (temp,mut f)=loop{let n=COUNTER.fetch_add(1,Ordering::Relaxed);let path=self.dir.join(format!(".profile-{}-{n}.tmp",std::process::id()));match opt.open(&path){Ok(f)=>break(path,f),Err(e) if e.kind()==io::ErrorKind::AlreadyExists=>continue,Err(e)=>return Err(e)}};
        let result=(||{f.write_all(&data)?;f.sync_all()?;drop(f);replace(&temp,&self.dir.join("profile.json"))?;
            #[cfg(unix)] {File::open(&self.dir)?.sync_all()?;} Ok(())})();
        if result.is_err(){let _=fs::remove_file(&temp);}result
    }
}
#[cfg(unix)]fn replace(from:&Path,to:&Path)->io::Result<()>{fs::rename(from,to)}
#[cfg(windows)]fn replace(from:&Path,to:&Path)->io::Result<()>{use std::os::windows::ffi::OsStrExt;#[link(name="kernel32")]extern "system"{fn MoveFileExW(a:*const u16,b:*const u16,flags:u32)->i32;}let a:Vec<_>=from.as_os_str().encode_wide().chain(Some(0)).collect();let b:Vec<_>=to.as_os_str().encode_wide().chain(Some(0)).collect();if unsafe{MoveFileExW(a.as_ptr(),b.as_ptr(),0x1|0x8)}==0{Err(io::Error::last_os_error())}else{Ok(())}}
