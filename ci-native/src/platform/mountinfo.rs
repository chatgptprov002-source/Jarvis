use super::*;
fn unescape(s:&str)->Option<String>{
    let b=s.as_bytes(); let mut out=Vec::with_capacity(b.len()); let mut i=0;
    while i<b.len(){if b[i]==b'\\' {let x=b.get(i+1..i+4)?; let c=match x {b"040"=>b' ',b"011"=>b'\t',b"012"=>b'\n',b"134"=>b'\\',_=>return None};out.push(c);i+=4;}else{out.push(b[i]);i+=1;}}
    String::from_utf8(out).ok()
}
pub fn parse_mountinfo(data:&str)->Vec<Mount>{
    let mut result=Vec::new();
    for line in data.lines(){
        let Some((left,right))=line.split_once(" - ") else{continue;};
        let a:Vec<_>=left.split_whitespace().collect();let b:Vec<_>=right.split_whitespace().collect();if a.len()<6||b.len()<3{continue;}
        let Some(path)=unescape(a[4]) else{continue;}; if !Path::new(&path).is_absolute(){continue;}
        let fs=b[0];let source=b[1];
        let remote=matches!(fs,"nfs"|"nfs4"|"cifs"|"smb3"|"9p"|"ceph"|"afs"|"glusterfs")||fs.starts_with("fuse")||fs=="autofs";
        let local=matches!(fs,"ext2"|"ext3"|"ext4"|"xfs"|"btrfs"|"zfs"|"f2fs"|"vfat"|"exfat"|"ntfs3"|"hfsplus"|"bcachefs"|"overlay"|"tmpfs");
        let meaningful=path=="/"||source.starts_with("/dev/")||remote||fs=="zfs"||path.starts_with("/media/")||path.starts_with("/mnt/")||path.starts_with("/run/user/")&&fs.starts_with("fuse");
        if !meaningful{continue;}
        // Never automatically touch remote/FUSE/autofs. Removable path hints are conservative.
        let removable=path.starts_with("/media/")||path.starts_with("/run/media/")||path.starts_with("/mnt/");
        let kind=if remote{"remote_or_provider"}else if removable{"removable_or_external"}else if local{"local"}else{"unknown"};
        result.push(Mount{id:format!("{}:{}:{}",a[0],a[2],a[3]),path,filesystem:Some(fs.into()),kind:kind.into(),read_only:Some(a[5].split(',').any(|x|x=="ro")),automatic_space_safe:local&&!remote&&!removable,space_at_inventory:None});
    }
    result.sort_by(|a,b|(&a.path,&a.id).cmp(&(&b.path,&b.id)));result
}
