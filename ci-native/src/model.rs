use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub const SCHEMA: u32 = 1;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identity {
    pub os: String,
    pub version: Option<String>,
    pub architecture: String,
    pub hardware: Option<String>, // domain-separated SHA-256, not raw ID
    pub installation: Option<String>,
    pub account: Option<String>,
    pub user: Option<String>,
    pub scope: Option<String>, // namespace/root context, additional corroboration
}
impl Identity {
    pub fn same_environment(&self, old: &Self) -> bool {
        self.os == old.os && self.architecture == old.architecture
            && self.hardware.is_some() && self.hardware == old.hardware
            && self.installation.is_some() && self.installation == old.installation
            && self.account.is_some() && self.account == old.account
            && self.scope.is_some() && self.scope == old.scope
    }
    // Scoped reuse is weaker than physical matching and only allowed when neither
    // observation has an available hardware UUID. All dynamic queries still revalidate.
    pub fn same_linux_scope(&self, old: &Self) -> bool {
        self.os == "linux" && old.os == "linux" && self.architecture == old.architecture
            && self.hardware.is_none() && old.hardware.is_none()
            && self.installation.is_some() && self.installation == old.installation
            && self.account.is_some() && self.account == old.account
            && self.scope.is_some() && self.scope == old.scope
    }
    pub fn same_macos_scope(&self, old: &Self) -> bool {
        self.os == "macos" && old.os == "macos" && self.architecture == old.architecture
            && self.installation.is_none() && old.installation.is_none()
            && self.hardware.is_some() && self.hardware == old.hardware
            && self.account.is_some() && self.account == old.account
            && self.scope.is_some() && self.scope == old.scope
    }
    pub fn complete(&self) -> bool { self.hardware.is_some() && self.installation.is_some() && self.account.is_some() && self.scope.is_some() }
}
/// Reject malformed IDs, common firmware placeholders, and repeated single nibbles.
pub fn normalize_uuid(input: &str) -> Option<String> {
    let s = input.trim();
    if s.len() != 32 && s.len() != 36 { return None; }
    if s.len() == 36 && ![8,13,18,23].iter().all(|&i| s.as_bytes()[i] == b'-') { return None; }
    let s = s.replace('-', "").to_ascii_lowercase();
    if s.len() != 32 || !s.bytes().all(|b| b.is_ascii_hexdigit()) || s.bytes().all(|b| b == s.as_bytes()[0]) { return None; }
    if ["03000200040005000006000700080009", "00020003000400050006000700080009", "12345678123412341234123456789abc", "0123456789abcdef0123456789abcdef"].contains(&s.as_str()) { return None; }
    Some(s)
}
pub fn digest(domain: &str, value: &str) -> String {
    let mut h = Sha256::new(); h.update(b"jarvis-device-profile-v1\0"); h.update(domain.as_bytes()); h.update(b"\0"); h.update(value.as_bytes());
    format!("{:x}", h.finalize())
}
pub fn uuid_digest(domain: &str, raw: Option<String>) -> Option<String> { raw.and_then(|v| normalize_uuid(&v)).map(|v| digest(domain, &v)) }

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Folder { pub path: String, pub source: String, pub authoritative: bool }
impl Folder {
    pub fn new(p: PathBuf, source: &str, authoritative: bool) -> Option<Self> {
        if !p.is_absolute() {return None;}
        Some(Self { path: p.into_os_string().into_string().ok()?, source: source.into(), authoritative })
    }
}
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hardware { pub logical_cpus_available: Option<usize>, pub memory_total_bytes: Option<u64>, pub cpu_model: Option<String>, pub computer_model: Option<String>, #[serde(default)] pub graphics: Vec<String> }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Access { pub status:String, pub list_hint:Option<bool>, pub create_hint:Option<bool> }
impl Access { pub fn unknown(status:&str)->Self{Self{status:status.into(),list_hint:None,create_hint:None}} }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Space { pub total_bytes: u64, pub available_to_user_bytes: u64 }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mount {
    pub id: String, pub path: String, pub filesystem: Option<String>, pub kind: String,
    pub read_only: Option<bool>, pub automatic_space_safe: bool,
    pub space_at_inventory: Option<Space>,
}
impl Mount {
    pub fn same_topology(&self, other: &Self) -> bool {
        self.id == other.id && self.path == other.path && self.filesystem == other.filesystem && self.kind == other.kind && self.read_only == other.read_only && self.automatic_space_safe == other.automatic_space_safe
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device { pub id: String, pub category: String, pub label: Option<String> }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tool { pub path: String, pub status: String }
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    pub schema: u32, pub identity: Identity, pub hardware: Hardware,
    pub folders: BTreeMap<String, Folder>, pub mounts: Vec<Mount>, pub devices: Vec<Device>,
    pub tools: BTreeMap<String, Tool>, pub user_roots: BTreeMap<String, Folder>,
    pub limitations: Vec<String>,
}
pub const USER_FOLDERS: &[&str] = &["home", "desktop", "downloads", "documents", "pictures", "music", "videos", "public", "templates", "config", "data", "cache", "local_data", "system", "system_root", "applications"];
pub fn path_string(p: &Path) -> Option<String> { p.to_str().map(str::to_owned) }

/// SMBIOS raw Windows table: 8-byte header, followed by structures and double NUL terminators.
/// UUID layout follows SMBIOS 2.6+ mixed endian; old tables are network byte order.
pub fn smbios_uuid(data: &[u8]) -> Option<String> {
    let header = data.get(..8)?;
    let n = u32::from_le_bytes(header[4..8].try_into().ok()?) as usize;
    let table = data.get(8..8usize.checked_add(n)?)?;
    let mut i = 0usize;
    while let Some(h) = table.get(i..i.checked_add(4)?) {
        let len = h[1] as usize;
        if len < 4 {return None;}
        let end = i.checked_add(len)?;
        let record = table.get(i..end)?;
        if h[0] == 1 && len >= 24 {
            let mut bytes: [u8;16] = record[8..24].try_into().ok()?;
            if (header[1],header[2]) >= (2,6) { bytes[..4].reverse(); bytes[4..6].reverse(); bytes[6..8].reverse(); }
            let s = bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().concat();
            return normalize_uuid(&s);
        }
        if h[0] == 127 { break; }
        let tail = table.get(end..)?;
        let terminator = tail.windows(2).position(|w| w == [0,0])?;
        i = end.checked_add(terminator)?.checked_add(2)?;
    }
    None
}
