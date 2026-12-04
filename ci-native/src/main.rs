use jarvis_device_profile::Engine;
use std::{path::PathBuf,time::Instant};
fn main(){
    let mut args=std::env::args_os().skip(1);let mut state=None;let mut op="snapshot".to_owned();let mut arg=String::new();let mut bench=0usize;
    while let Some(a)=args.next(){match a.to_str(){Some("--state")=>state=args.next().map(PathBuf::from),Some("--bench")=>bench=args.next().and_then(|x|x.to_str()?.parse().ok()).unwrap_or(100),Some("--help")=>{println!("jarvis-device-profile [--state ABSOLUTE_PATH] [--bench N] [snapshot|folder NAME|folder_status NAME|mounts|devices|space MOUNT|tools|hardware]");return;},Some(x)=>{op=x.into();arg=args.next().map(|x|x.to_string_lossy().into_owned()).unwrap_or_default();break;},None=>{eprintln!("invalid command");std::process::exit(2);}}}
    let state=match state.map(Ok).unwrap_or_else(Engine::default_state){Ok(p)=>p,Err(e)=>{eprintln!("{e}");std::process::exit(2);}};
    if bench>0{let bench=bench.min(10000);let mut identity=Vec::new();let mut startup=Vec::new();let mut statuses=std::collections::BTreeMap::new();for _ in 0..bench{let start=Instant::now();let e=Engine::open(&state,false);identity.push(e.identity_us);startup.push(start.elapsed().as_micros());*statuses.entry(e.startup_status.clone()).or_insert(0usize)+=1;}
        fn stats(mut v:Vec<u128>)->serde_json::Value{v.sort_unstable();let n=v.len();serde_json::json!({"min_us":v[0],"p50_us":v[(n-1)/2],"p95_us":v[((n*95).div_ceil(100))-1],"max_us":v[n-1]})}
        println!("{}",serde_json::json!({"runs":bench,"identity":stats(identity),"startup":stats(startup),"statuses":statuses,"warning":"same process; includes any cold/rebuild runs; not a full process startup benchmark"}));return;}
    let mut e=Engine::open(&state,false);match e.query(&op,&arg){Ok(v)=>println!("{}",serde_json::to_string_pretty(&v).unwrap()),Err(err)=>{eprintln!("{err}");std::process::exit(1);}}
}
