"""CI-only Android runtime validation; no permissions are granted to the test app."""
import hashlib,json,os,pathlib,shutil,subprocess,sys,zipfile
P=pathlib.Path(__file__).resolve().parent
ROOT=P.parent
OUT=P/"out"
OUT.mkdir(exist_ok=True)
SDK=pathlib.Path(os.environ["ANDROID_HOME"])
NDK=pathlib.Path(os.environ.get("ANDROID_NDK_LATEST_HOME") or os.environ["ANDROID_NDK_HOME"])
BT=SDK/"build-tools/35.0.0"
JAR=SDK/"platforms/android-35/android.jar"
COMP=NDK/"toolchains/llvm/prebuilt/linux-x86_64/bin"
TARGETS={"x86_64-linux-android":("x86_64","x86_64-linux-android24-clang"),"aarch64-linux-android":("arm64-v8a","aarch64-linux-android24-clang"),"armv7-linux-androideabi":("armeabi-v7a","armv7a-linux-androideabi24-clang"),"i686-linux-android":("x86","i686-linux-android24-clang")}
def run(args,**kw):
    return subprocess.run([str(v) for v in args],check=True,text=True,**kw)
def build():
    n=ROOT/"ci-native"
    env=os.environ.copy()
    for t,(_,clang) in TARGETS.items():
        run(["rustup","target","add",t])
        env["CARGO_TARGET_"+t.upper().replace("-","_")+"_LINKER"]=str(COMP/clang)
        run(["cargo","build","--release","--target",t],cwd=n,env=env)
    p=run(["cargo","test","--release","--target","x86_64-linux-android","--no-run","--message-format=json"],cwd=n,env=env,capture_output=True)
    names={}
    for line in p.stdout.splitlines():
        try:r=json.loads(line)
        except ValueError:continue
        if r.get("reason")!="compiler-artifact" or not r.get("profile",{}).get("test") or not r.get("executable"):continue
        k=r["target"]["kind"]
        key="runtime" if "test" in k else "lib" if "lib" in k or "cdylib" in k or "rlib" in k else "main" if "bin" in k else None
        if key:
            path=pathlib.Path(r["executable"])
            assert path.is_file(),path
            dest=OUT/("test-"+key)
            shutil.copy2(path,dest)
            names[key]=str(dest)
    assert "runtime" in names and "lib" in names, names
    print("Staged Android test suites:",sorted(names))
    classes=OUT/"classes";classes.mkdir(exist_ok=True)
    dex=OUT/"dex";dex.mkdir(exist_ok=True)
    run(["javac","-source","8","-target","8","-classpath",JAR,"-d",classes,P/"Probe.java"])
    run([BT/"d8","--min-api","24","--lib",JAR,"--output",dex,classes/"com/jarvis/ci/Probe.class"])
    key=OUT/"ephemeral.jks"
    if not key.exists():run(["keytool","-genkeypair","-keystore",key,"-storepass","ci-test-only","-keypass","ci-test-only","-alias","probe","-dname","CN=CI Probe","-keyalg","RSA","-validity","7"])
    for t in ["x86_64-linux-android","aarch64-linux-android"]:
        abi,clang=TARGETS[t]
        lib=n/"target"/t/"release/libjarvis_device_profile.so"
        probe=OUT/abi/"libjarvis_probe.so";probe.parent.mkdir(exist_ok=True)
        run([COMP/clang,"-shared","-fPIC","-O2","-Wl,--no-undefined",P/"probe.c","-L",lib.parent,"-ljarvis_device_profile","-o",probe])
        unsigned=OUT/(abi+"-unsigned.apk");aligned=OUT/(abi+"-aligned.apk");apk=OUT/(abi+".apk")
        run([BT/"aapt2","link","-I",JAR,"--manifest",P/"AndroidManifest.xml","-o",unsigned])
        with zipfile.ZipFile(unsigned,"a",compression=zipfile.ZIP_STORED) as z:
            z.write(dex/"classes.dex","classes.dex")
            z.write(probe,"lib/"+abi+"/libjarvis_probe.so")
            z.write(lib,"lib/"+abi+"/libjarvis_device_profile.so")
        run([BT/"zipalign","-f","-p","4",unsigned,aligned])
        run([BT/"apksigner","sign","--ks",key,"--ks-pass","pass:ci-test-only","--key-pass","pass:ci-test-only","--out",apk,aligned])
        run([BT/"apksigner","verify",apk])
def execute():
    base="/data/local/tmp/jarvis-ci-v2"
    run(["adb","shell","mkdir","-p",base,base+"/home"])
    uid=run(["adb","shell","id","-u"],capture_output=True).stdout.strip()
    assert uid!="0"
    for test in sorted(OUT.glob("test-*")):
        remote=base+"/"+test.name
        run(["adb","push",test,remote])
        run(["adb","shell","chmod","755",remote])
        result=run(["adb","shell",f"HOME={base}/home TMPDIR={base} {remote}"],capture_output=True).stdout
        print(test.name,result)
        assert "test result: ok." in result
    assert (OUT/"test-runtime").exists() and (OUT/"test-lib").exists()
    run(["adb","push",ROOT/"ci-native/target/x86_64-linux-android/release/jarvis-device-profile",base+"/dp"])
    run(["adb","shell","chmod","755",base+"/dp"])
    result=run(["adb","shell",f"HOME={base}/home {base}/dp --state {base}/state --bench 100"],capture_output=True).stdout
    print("Android shell benchmark",result)
    abis=run(["adb","shell","getprop","ro.product.cpu.abilist"],capture_output=True).stdout.strip().split(",")
    statuses={}
    for abi in ["x86_64","arm64-v8a"]:
        if abi not in abis:
            statuses[abi]="not runnable: emulator does not advertise ABI";continue
        subprocess.run(["adb","uninstall","com.jarvis.ci"],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        run(["adb","install",OUT/(abi+".apk")])
        out=run(["adb","shell","am","instrument","-w","-r","com.jarvis.ci/.Probe"],capture_output=True).stdout
        print(abi,out)
        assert "JARVIS_SANDBOX_PASS" in out and "INSTRUMENTATION_CODE: -1" in out,out
        statuses[abi]="passed"
    assert statuses.get("x86_64")=="passed"
    results={}
    for t,(abi,_) in TARGETS.items():
        p=ROOT/"ci-native"/"target"/t/"release/libjarvis_device_profile.so"
        results[abi]={"bytes":p.stat().st_size,"sha256":hashlib.sha256(p.read_bytes()).hexdigest(),"app_sandbox":statuses.get(abi,"compile only")}
    (OUT/"android-verification.json").write_text(json.dumps(results,indent=2))
    print(json.dumps(results,indent=2))
if __name__=="__main__":
    {"build":build,"execute":execute}[sys.argv[1]]()
