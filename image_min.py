import base64, hashlib, json, tempfile
from pathlib import Path
from admission import ImageDenied, MountedImage, Policy, Releases, proof

PAGE = 4096
def sha(b): return hashlib.sha256(b).hexdigest()
def b64(b): return base64.b64encode(b).decode()
def page(seed):                                   # 一块高熵 4 KiB 页
    out = bytearray()
    n = 0
    while len(out) < PAGE:
        out += hashlib.sha256(f'{seed}-{n}'.encode()).digest(); n += 1
    return bytes(out[:PAGE])

A, B, C = page('A'), page('B'), page('C')
root = Path(tempfile.mkdtemp(prefix='image-min-'))
db, work = root / 'catalog.db', root / 'work'
work.mkdir()
# 每个通道用自己的密钥：read_batch 规定同一原始密钥在批内只能占一个名额。
keys = {ch: hashlib.sha256(f'{ch}-builder'.encode()).digest() for ch in ('arm', 'x86')}

def publish(rel, channel, document):
    body = json.dumps(document, separators=(',', ':'), sort_keys=True).encode()
    path = root / f'{channel}.json'; path.write_bytes(body)
    rel.publish(channel, 'v1', path,
                {'builder': proof(keys[channel], channel, 'v1', sha(body))})

rel = Releases(db, {ch: Policy({'builder': keys[ch]}, 1) for ch in ('arm', 'x86')})
# 组件正文：requires 声明依赖提供方，files 是 路径→标准 Base64 原始内容
publish(rel, 'arm', {'requires': [], 'files': {'bin/run': b64(A + B)}})
publish(rel, 'x86', {'requires': [], 'files': {'bin/run': b64(B + C)}})

image = root / 'medium.img'
descriptor = rel.build_image(['arm', 'x86'], {'arm': ['arm'], 'x86': ['x86']},
                             image, slots=3, work_dir=work)
print('image bytes:', descriptor['image_size'], 'slot 数:', descriptor['image_size'] // PAGE)

# —— 移交现场：只把 descriptor(JSON) 和镜像槽交给现场 ——
handed = json.loads(json.dumps(descriptor))
raw = image.read_bytes()
def read_slot(slot):                              # 现场按槽读；坏介质可抛 OSError
    return raw[slot * PAGE:(slot + 1) * PAGE]

mounted = MountedImage(handed, read_slot)          # 构造不读介质
print(mounted.read('arm', 'bin/run', PAGE - 2, 4) == A[-2:] + B[:2])   # 跨页读
print(mounted.read('x86', 'bin/run', 0, 4) == B[:4])
try:
    mounted.read('arm', 'plugins/core', 0, 1)
except ImageDenied as denied:
    print('denied:', denied.reason)                # path_missing

# —— 现场介质读失败时 ——
def broken_slot(slot):
    raise OSError('medium offline')                # OSError 原样传播，可换槽/重试
try:
    MountedImage(handed, broken_slot).read('arm', 'bin/run', 0, 4)
except OSError as exc:
    print('retry later:', exc)
def wrong_length(slot):
    return b'short'                                # 长度错误 → image_mismatch
try:
    MountedImage(handed, wrong_length).read('arm', 'bin/run', 0, 4)
except ImageDenied as denied:
    print('corrupt:', denied.reason)               # image_mismatch
