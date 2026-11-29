"""Real import-slot test plus SDK arm64e codegen, never a PAC runtime simulator."""
import argparse
from pathlib import Path
import hashlib
import json
import re
import subprocess
import sys


def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--mode",choices=("codegen","runtime"),required=True)
    parser.add_argument("--artifacts",type=Path,required=True)
    args=parser.parse_args()
    if sys.platform!="darwin":
        print("SKIP: actual Mach-O and Apple SDK are required")
        return 0
    root=Path(__file__).resolve().parents[1]
    out=args.artifacts.resolve();out.mkdir(parents=True,exist_ok=True)
    commands=[]
    def run(command):
        p=subprocess.run(command,cwd=root,capture_output=True,text=True)
        commands.append({"command":command,"exit":p.returncode,"stdout":p.stdout,"stderr":p.stderr})
        print(p.stdout,end="");print(p.stderr,end="",file=sys.stderr)
        (out/"COMMANDS.json").write_text(json.dumps(commands,indent=2))
        if p.returncode: raise subprocess.CalledProcessError(p.returncode,command)
    source=root/"src/core/fishhook.c"
    print("SOURCE_SHA256",hashlib.sha256(source.read_bytes()).hexdigest(),flush=True)
    if args.mode=="runtime":
        library=out/"owned_lookup.dylib";binary=out/"fishhook_function_pointer_test"
        run(["xcrun","clang","-std=c11","-O2","-Wall","-Wextra","-Werror","-dynamiclib","tests/fishhook_function_pointer_dylib.c","-o",str(library)])
        run(["xcrun","clang","-std=c11","-O2","-Wall","-Wextra","-Werror","-Isrc/core","tests/fishhook_function_pointer_test.c",str(source),"-o",str(binary)])
        run([str(binary),str(library)])
        return 0
    text=source.read_text()
    original=re.search(r"\*\(cur->rebindings\[j\]\.replaced\)\s*=\s*([^;]+);",text).group(1)
    slot=re.search(r"indirect_symbol_bindings\[i\]\s*=\s*([^;]+);",text).group(1)
    original=original.replace("indirect_symbol_bindings[i]","value")
    slot=slot.replace("&indirect_symbol_bindings[i]","slot").replace("cur->rebindings[j].replacement","replacement")
    probe=f'#include {json.dumps(str(source))}\n'
    probe+=f'__attribute__((noinline,used)) void *probe_original_auth(void *value) {{bool authenticated=true;(void)authenticated;return {original};}}\n'
    for name,value in (("auth","true"),("plain","false")):
        probe+=f'__attribute__((noinline,used)) void *probe_slot_{name}(void *replacement,void **slot) {{bool authenticated={value};(void)authenticated;(void)slot;return {slot};}}\n'
    matrix="dh_pac_slot_value(" in text
    if matrix:
        for key in range(4):
            for ad in range(2):
                probe+=f'__attribute__((noinline,used)) void *probe_key{key}_ad{ad}(void *p,void **s){{return dh_pac_slot_value(p,s,true,{str(bool(ad)).lower()},0x1234,{key});}}\n'
            probe+=f'__attribute__((noinline,used)) void *probe_original_key{key}(void *p){{return dh_pac_original(p,true,{key});}}\n'
    path=out/"production-expressions.c";path.write_text(probe)
    asm=out/"production-expressions-arm64e.s"
    run(["xcrun","--sdk","iphoneos","clang","-arch","arm64e","-miphoneos-version-min=15.0","-std=c11","-O2","-Wall","-Wextra","-Werror","-S",str(path),"-o",str(asm)])
    assembly=asm.read_text()
    def body(name):
        start=assembly.index("_"+name+":");return assembly[start:assembly.index(".cfi_endproc",start)]
    def sign_instruction(b,key):
        # Apple Clang's iOS15 target uses HINT PACIA1716/PACIB1716, not
        # necessarily PACIA/PACIZA aliases. Check its actual modifier as well.
        return bool(re.search(r"\b"+("pacia(?:1716)?"if key==0 else"pacib(?:1716)?"if key==1 else"pacda"if key==2 else"pacdb")+r"\b",b))
    def c_zero_signed(b):
        return bool(re.search(r"\bpaciza\b",b))or (sign_instruction(b,0)and bool(re.search(r"\bmov\s+x16, #0\b",b)))
    checks={
        "original-is-C-IA-zero-signed":c_zero_signed(body("probe_original_auth")),
        "auth-GOT-replacement-is-stripped-then-slot-IA-signed":bool(re.search(r"\bxpaci\b",body("probe_slot_auth")))and sign_instruction(body("probe_slot_auth"),0)and bool(re.search(r"\bmovk\b",body("probe_slot_auth"))),
        "plain-import-gets-raw-not-C-PAC":bool(re.search(r"\bxpaci\b",body("probe_slot_plain")))and not sign_instruction(body("probe_slot_plain"),0)and not c_zero_signed(body("probe_slot_plain")),
        "shared-signing-matrix-present":matrix,
    }
    if matrix:
        for key in range(4):
            for ad in range(2):
                b=body(f"probe_key{key}_ad{ad}")
                checks[f"key{key}-ad{ad}-correct-key"]=sign_instruction(b,key)
                checks[f"key{key}-ad{ad}-address-blend"]=bool(re.search(r"\bmovk\b",b))==bool(ad)
            b=body(f"probe_original_key{key}")
            checks[f"original-key{key}-strip-correct-and-sign-C"]=bool(re.search(r"\b"+("xpacd"if key>=2 else"xpaci")+r"\b",b))and c_zero_signed(b)
    result={"checks":checks,"sourceSHA256":hashlib.sha256(source.read_bytes()).hexdigest(),"boundary":"actual SDK arm64e assembly; not PAC hardware execution"}
    (out/"RESULT.json").write_text(json.dumps(result,indent=2))
    for name,ok in checks.items():print(("PASS "if ok else"FAIL ")+name)
    return 0 if all(checks.values())else 1


if __name__=="__main__":sys.exit(main())
