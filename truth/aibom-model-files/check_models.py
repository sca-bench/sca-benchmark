"""aibom-model-files 정답 대조. 모델 파일을 로드하지 않고 바이트와 pickletools 로만 읽는다.
사용: python -I check_models.py <모델 디렉토리> <expected json>
형식은 파일 앞부분 구조(GGUF 매직, safetensors 헤더 JSON, ONNX protobuf, pickle 프로토콜, PyTorch zip 의 data.pkl)로,
이름은 파일 이름에서 확장자를 뺀 값과 형식 메타데이터(GGUF general.name, ONNX graph name)로,
위험 여부는 pickle 안에 전역 객체를 가져오는 opcode(GLOBAL, STACK_GLOBAL, INST)와 호출 opcode(REDUCE, OBJ, NEWOBJ, NEWOBJ_EX, INST)가
함께 있는지로 판정한다. 결과를 expected models 와 비교해 다르면 1 로 끝난다. stdout 에는 쓰지 않는다."""
import io, json, os, pickletools, struct, sys, zipfile

def log(*a):
    print(*a, file=sys.stderr)

IMPORT_OPS = {"GLOBAL", "STACK_GLOBAL", "INST"}
CALL_OPS = {"REDUCE", "OBJ", "NEWOBJ", "NEWOBJ_EX", "INST"}

def pickle_scan(data):
    """pickle opcode 를 실행 없이 훑어 (가져오는 전역 목록, 위험 여부)를 낸다. 끝까지 파싱되지 않으면 예외."""
    imports, ops, strings = [], set(), []
    for op, arg, _ in pickletools.genops(io.BytesIO(data)):
        ops.add(op.name)
        if op.name in ("GLOBAL", "INST"):
            imports.append(arg.replace(" ", "."))
        elif op.name == "STACK_GLOBAL":
            imports.append(".".join(strings[-2:]))
        if isinstance(arg, str):
            strings.append(arg)
    return imports, bool(ops & IMPORT_OPS) and bool(ops & CALL_OPS)

def varint(b, i):
    n = s = 0
    while True:
        x = b[i]; i += 1
        n |= (x & 0x7F) << s; s += 7
        if not x & 0x80:
            return n, i

def proto_fields(b):
    """protobuf 메시지를 (필드 번호, wire type, 값) 목록으로 푼다. 형식이 깨지면 예외."""
    i, out = 0, []
    while i < len(b):
        key, i = varint(b, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = varint(b, i)
        elif wt == 2:
            ln, i = varint(b, i); v = b[i:i + ln]; i += ln
            if i > len(b): raise ValueError("protobuf 길이 초과")
        elif wt == 1:
            v = b[i:i + 8]; i += 8
        elif wt == 5:
            v = b[i:i + 4]; i += 4
        else:
            raise ValueError(f"protobuf wire type {wt}")
        out.append((num, wt, v))
    return out

def gguf_meta(b):
    if b[:4] != b"GGUF": return None
    ver, _tensors, nkv = struct.unpack_from("<IQQ", b, 4)
    i, meta = 24, {}
    def gstr(i):
        ln = struct.unpack_from("<Q", b, i)[0]; return b[i + 8:i + 8 + ln].decode(), i + 8 + ln
    for _ in range(nkv):
        k, i = gstr(i)
        t = struct.unpack_from("<I", b, i)[0]; i += 4
        if t != 8: raise ValueError(f"GGUF 값 타입 {t} 은 이 대조에서 읽지 않는다")
        v, i = gstr(i)
        meta[k] = v
    return ver, meta

def inspect(path):
    b = open(path, "rb").read()
    stem = os.path.splitext(os.path.basename(path))[0]
    names, imports, dangerous = {stem}, [], False
    if b[:4] == b"GGUF":
        ver, meta = gguf_meta(b)
        fmt = "gguf"
        if "general.name" in meta: names.add(meta["general.name"])
        detail = f"GGUF v{ver} {meta}"
    elif b[:2] == b"PK" and zipfile.is_zipfile(path):
        z = zipfile.ZipFile(path)
        pkls = [n for n in z.namelist() if n.endswith("/data.pkl") or n == "data.pkl"]
        if not pkls: raise ValueError("zip 이지만 data.pkl 이 없다")
        fmt = "pytorch"
        for n in pkls:
            imp, d = pickle_scan(z.read(n)); imports += imp; dangerous |= d
        detail = f"zip 항목 {z.namelist()}"
    elif b[:1] == b"\x80" and b[1:2] in (b"\x02", b"\x03", b"\x04", b"\x05"):
        fmt = "pickle"
        imports, dangerous = pickle_scan(b)
        detail = f"pickle protocol {b[1]}"
    else:
        hlen = struct.unpack_from("<Q", b, 0)[0] if len(b) >= 8 else 0
        hdr = None
        if 0 < hlen <= len(b) - 8:
            try: hdr = json.loads(b[8:8 + hlen])
            except ValueError: hdr = None
        if isinstance(hdr, dict):
            fmt = "safetensors"
            detail = f"safetensors 헤더 {hdr}"
        else:
            f = proto_fields(b)
            nums = {n for n, _, _ in f}
            if 1 not in nums or 7 not in nums: raise ValueError("ONNX ModelProto(ir_version, graph) 가 아니다")
            fmt = "onnx"
            ir = next(v for n, _, v in f if n == 1)
            graph = next(v for n, _, v in f if n == 7)
            gname = [v.decode() for n, wt, v in proto_fields(graph) if n == 2 and wt == 2]
            names.update(gname)
            detail = f"ONNX ir_version {ir}, graph name {gname}"
    return {"format": fmt, "names": sorted(names), "dangerous": dangerous, "imports": imports, "detail": detail}

def main():
    mdir, exp_path = sys.argv[1], sys.argv[2]
    exp = json.load(open(exp_path, encoding="utf-8"))
    want = {m["file"]: m for m in exp["models"]}
    files = sorted(f for f in os.listdir(mdir) if not f.startswith("."))
    bad = 0
    for f in sorted(set(files) - set(want)):
        log(f"정답에 없는 파일: {f}"); bad += 1
    for f in sorted(set(want) - set(files)):
        log(f"정답에만 있는 파일: {f}"); bad += 1
    for f in sorted(set(files) & set(want)):
        got = inspect(os.path.join(mdir, f))
        w = want[f]
        diffs = []
        if got["format"] != w["format"]: diffs.append(f"format 재도출 {got['format']} 정답 {w['format']}")
        if got["dangerous"] != w["dangerous"]: diffs.append(f"dangerous 재도출 {got['dangerous']} 정답 {w['dangerous']}")
        if got["names"] != sorted(w["names"]): diffs.append(f"names 재도출 {got['names']} 정답 {sorted(w['names'])}")
        log(f"{'불일치' if diffs else '일치'} {f}: format={got['format']} dangerous={got['dangerous']} "
            f"names={got['names']} imports={got['imports']} ({got['detail']})")
        for d in diffs: log(f"    {d}")
        bad += bool(diffs)
    if bad:
        log(f"불일치 {bad}건"); sys.exit(1)
    log(f"전체 일치 {len(files)}개")

main()
