"""aibom-model-files fixture 의 AI 모델 파일을 표준 라이브러리만으로 만든다. 가중치는 의미 없는 작은 값이다.
unsafe.pkl 과 unsafe.pt 는 pickle 로드 시 builtins.eval 을 호출하도록 만든 위험 직렬화 예시다.
eval 하는 식은 출력만 하는 무해한 문자열이다. 절대 로드(pickle.load, torch.load)하지 않는다."""
# 사용: python3 -I scripts/make-aibom-fixture.py fixtures/aibom-model-files
import json, struct, zipfile, io, os, sys
out = sys.argv[1]
os.makedirs(out, exist_ok=True)

# safetensors: 8바이트 헤더 길이 + JSON 헤더 + 데이터
data = struct.pack("<4f", 0.0, 1.0, 2.0, 3.0)
hdr = json.dumps({"w": {"dtype": "F32", "shape": [2, 2], "data_offsets": [0, len(data)]}, "__metadata__": {"format": "pt"}}).encode()
hdr += b" " * ((8 - len(hdr) % 8) % 8)
open(f"{out}/tiny-classifier.safetensors", "wb").write(struct.pack("<Q", len(hdr)) + hdr + data)

# GGUF v3: magic, version, tensor_count, kv_count, kv(general.architecture = "llama"), kv(general.name)
def gstr(s): b = s.encode(); return struct.pack("<Q", len(b)) + b
kv = gstr("general.architecture") + struct.pack("<I", 8) + gstr("llama")
kv += gstr("general.name") + struct.pack("<I", 8) + gstr("tiny-llama")
open(f"{out}/tiny-llama.gguf", "wb").write(b"GGUF" + struct.pack("<IQQ", 3, 0, 2) + kv)

# ONNX: ModelProto 를 protobuf 로 직접 인코딩(ir_version=8, producer_name, graph{name}, opset_import{version=17})
def varint(n):
    b = bytearray()
    while True:
        x = n & 0x7F; n >>= 7
        b.append(x | (0x80 if n else 0))
        if not n: return bytes(b)
def field(num, wt, payload):
    key = varint((num << 3) | wt)
    return key + (payload if wt == 0 else varint(len(payload)) + payload)
graph = field(2, 2, b"scab_graph")  # GraphProto.name = 2
opset = field(2, 0, varint(17))     # OperatorSetIdProto.version = 2
model = field(1, 0, varint(8)) + field(2, 2, b"scab") + field(7, 2, graph) + field(8, 2, opset)
open(f"{out}/tiny-graph.onnx", "wb").write(model)

# 위험 pickle: GLOBAL builtins eval + REDUCE. protocol 2.
payload = b"\x80\x02cbuiltins\neval\nq\x00X\x13\x00\x00\x00print('scab-bench')q\x01\x85q\x02Rq\x03."
open(f"{out}/payload-eval.pkl", "wb").write(payload)
# 안전한 pickle: 전역 참조 없이 dict 만 담는다(로드해도 코드가 실행되지 않는다)
open(f"{out}/plain-weights.pkl", "wb").write(b"\x80\x02}q\x00X\x01\x00\x00\x00wq\x01K\x01s.")
# PyTorch 형식(zip 안 data.pkl)에 같은 위험 pickle
buf = io.BytesIO()
with zipfile.ZipFile(buf, "w") as z:
    z.writestr("archive/data.pkl", payload)
    z.writestr("archive/version", "3\n")
open(f"{out}/payload-eval-torch.pt", "wb").write(buf.getvalue())
print("ok:", out)
