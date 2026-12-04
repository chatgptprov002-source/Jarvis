import ctypes,json,os,pathlib,statistics,sys,tempfile,time
import psutil
base=pathlib.Path(sys.argv[1]).resolve()
library={"win32":"jarvis_device_profile.dll","darwin":"libjarvis_device_profile.dylib"}.get(sys.platform,"libjarvis_device_profile.so")
path=base/library
process=psutil.Process()
rss0=process.memory_info().rss
lib=ctypes.CDLL(str(path))
lib.jarvis_dp_abi_version.restype=ctypes.c_uint32
assert lib.jarvis_dp_abi_version()==1
lib.jarvis_dp_open.argtypes=[ctypes.c_char_p,ctypes.c_uint8];lib.jarvis_dp_open.restype=ctypes.c_void_p
lib.jarvis_dp_query.argtypes=[ctypes.c_void_p,ctypes.c_char_p,ctypes.c_char_p];lib.jarvis_dp_query.restype=ctypes.c_void_p
lib.jarvis_dp_close.argtypes=[ctypes.c_void_p];lib.jarvis_dp_close.restype=None
lib.jarvis_dp_string_free.argtypes=[ctypes.c_void_p];lib.jarvis_dp_string_free.restype=None
def query(h,op,arg=b""):
    ptr=lib.jarvis_dp_query(h,op,arg)
    assert ptr
    try: r=json.loads(ctypes.string_at(ptr))
    finally: lib.jarvis_dp_string_free(ptr)
    assert r["ok"],r.get("error")
    return r["result"]
def stats(a):
    a=sorted(a);return {"p50":statistics.median(a),"p95":a[(len(a)*95+99)//100-1],"max":a[-1]}
with tempfile.TemporaryDirectory(prefix="jarvis-univ-") as t:
    state=str(pathlib.Path(t).resolve()).encode("utf-8")
    h=lib.jarvis_dp_open(state,0);assert h
    s=query(h,b"snapshot");adapter=s.get("adapter","baseline");cold=s["startup_us"]
    lib.jarvis_dp_close(h)
    identity=[];startup=[];wall=[];statuses={}
    c=time.process_time()
    for i in range(300):
        start=time.perf_counter_ns()
        h=lib.jarvis_dp_open(state,0);assert h
        wall.append((time.perf_counter_ns()-start)/1000)
        s=query(h,b"snapshot");identity.append(s["identity_us"]);startup.append(s["startup_us"])
        k=s["startup_status"];statuses[k]=statuses.get(k,0)+1
        lib.jarvis_dp_close(h)
    cpu=time.process_time()-c
    rss=process.memory_info().rss-rss0
    h=lib.jarvis_dp_open(state,1);assert h
    event=query(h,b"snapshot")["event_status"]
    c=time.process_time();time.sleep(2);idle=time.process_time()-c
    lib.jarvis_dp_close(h)
    print(json.dumps({"label":sys.argv[2],"adapter":adapter,"os":s["profile"]["identity"]["os"],"arch":s["profile"]["identity"]["architecture"],"cold_us":cold,"identity_us":stats(identity),"startup_us":stats(startup),"open_wall_us":stats(wall),"statuses":statuses,"active_cpu_s":cpu,"idle_cpu_2s":idle,"rss_delta_bytes":rss,"library_bytes":path.stat().st_size,"events":event},sort_keys=True))
