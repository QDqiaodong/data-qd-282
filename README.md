# Threshold release admission

`Releases.publish` reads a small build artifact and checks statements from enough distinct signers trusted for the target deployment channel. Each HMAC-SHA-256 statement authenticates the channel, revision and SHA-256 of the bytes. A successful publish atomically puts the approved bytes and their evidence into a local SQLite channel catalog. An invalid candidate leaves the previous entry intact.

`Releases.read` applies the policy supplied to that reader to the stored artifact and evidence before returning its revision and bytes. An operator can reopen with revised policy and immediately stop a reader from distributing artifacts supported by revoked signers. An admitted artifact is limited to 1 MiB. Each reader owns its policy snapshot. Coordinating rollout to multiple readers is the application's responsibility. HMAC proofs are for a trusted symmetric-key deployment where the verifier holds signing keys. There is no third-party nonrepudiation. The demo uses synthetic bytes and deliberately public fixture keys in a temporary database.

Python 3.9+ and its standard library for the original `publish`/`read` path; the delta entry points below were exercised on Python 3.11 with the stdlib `sqlite3` (SQLite 3.40, Linux local 4 KiB-page WAL). The offline-recovery entries target and were acceptance-tested on Python 3.11+ with the same standard library and local WAL. The `read_batch` batch entry targets and was acceptance-tested on Python 3.11+ with the same standard library and local WAL. The quota rollback retention entries (`retain_point`/`drop_point`/`restore_point`) likewise target and were acceptance-tested on Python 3.11+ with the standard library and local WAL. No packages to install.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
.venv/bin/python -B delta_example.py
.venv/bin/python -B recovery_example.py
.venv/bin/python -B rollback_example.py
.venv/bin/python -B rollout_min_example.py
```

```text
served=('v1', b'approved bytes') denied=['modified artifact', 'revoked signer']
```

## 离线恢复材料（`capture_recovery` / `repair_active`）

活动正文在边缘节点上可能发生静默损坏，而 `Releases` 目录、修订与背书仍可打开。冷存储只为每组正文保留少量恢复页，故障时每组最多读取两次。`capture_recovery` 在制品完好时制备材料，`repair_active` 在损坏后原地修复同一活动制品；修复期间普通 `publish` 仍可更新目录。

### 制备

`capture_recovery(channel) -> (manifest, recovery_pages)`：

- 从一个固定的 SQLite 读视图取出活动修订、实际正文与存储背书，按本实例 `Policy` 与原有 `proof` 规则核验后才返回；不改目录、不写库。
- 制品范围：长度 32 KiB 的整数倍，且不超过 `MAX_BYTES`。正文每 4 KiB 一页、每 8 页一组。
- 每组生成 2 个 4 KiB 恢复页（GF(256) 上的 (10, 8) 纠删码，能还原组内任意两处故障）。`recovery_pages` 是嵌套元组，与 `manifest['recovery_digests']` 逐组逐项对应，每组恰 2 页。1 MiB 制品共 32 组，实际保存 32×2×4 KiB = 256 KiB 恢复字节。
- `manifest` 是 JSON 可往返字典，只含：`format`（`rs10x8-v1`）、`channel`、`revision`、`size`、`digest`、`attestations`、`data_digests`（正文页摘要列表）、`recovery_digests`（每组的恢复页摘要列表）。清单含摘要和 `size`，不含正文和密钥。
- 制备时本实例策略拒绝背书 → `RecoveryDenied.reason = 'policy_rejected'`；缺少实例策略或活动记录 → `'missing_channel'`；活动记录超出上述范围 → `ValueError`。

### 修复

`repair_active(manifest, read_recovery) -> (revision, digest)`：

- `read_recovery(group, slot)` 是调用方同步冷存储读取函数（均从零计数），返回 4 KiB `bytes` 或 `None`（缺页）。长度或 SHA-256 与清单不符按损坏处理；冷存储函数抛出的异常原样传播。
- 从同一读视图读取当前制品与证据：缺活动制品或缺实例策略 → `missing_channel`；修订、长度或完整背书映射与清单不同 → `stale_release`。这两种情况都不访问冷存储。
- 用清单中 `data_digests` 对实际正文逐页比对定位损坏。修复不会把“修订名相同/长度相同/SQLite 行存在”当作正文完好。
- 每组损坏的正文页与冷存储缺页/坏页合计至多 2 页时必须恢复全部原始字节；组内 3 页正文损坏、冷存储两次都不可用或还原后整件摘要不符 → `unrecoverable`。
- 只对含正文坏页的组请求恢复页：完好组零请求；含坏页组最多调用 2 次（失败的读取也计数）；同一序号不重试，坏页之后改取另一序号。
- 还原后的完整字节必须重新匹配清单整件摘要，并按当前实例 `Policy` 与原 `proof` 规则重新核验；拒绝 → `policy_rejected`。
- 提交使用 `BEGIN IMMEDIATE`，并再次核对目录中的修订、正文实际摘要与完整背书映射；如果这次修复读取之后它们已变化（例如冷存储读取期间另一实例 `publish` 了新的同修订制品），抛 `stale_release` 并保留当前记录，不覆盖独立发布的新活动制品。
- 成功只原子替换 `active.contents`；修订、背书与待激活的差分进度保持原样，之后原差分已确认页仍可直接 `activate_delta`。
- 正文已经完好时也要按当前策略验证并直接返回 `(revision, digest)`：无冷存储读取、无写入；重复修复同样零读取。

参数或清单形状非法（字段集合不符、`size` 不是 32 KiB 整数倍、摘要不是 64 位小写十六进制、`data_digests`/`recovery_digests` 计数不符、每组不是 2 至 4 项等）以及不支持的 `format` 一律 `ValueError`。失败不会留下部分修复。

### 最小可运行例子

仓库内 `recovery_example.py` 覆盖成功修复、坏页重试与零读取重试，`python3 -B recovery_example.py`：

```python
import hashlib, json, sqlite3, tempfile
from pathlib import Path
from admission import Policy, Releases, proof

PAGE, GROUP, CHANNEL = 4096, 8 * 4096, 'edge'
keys = {'builder': b'B' * 32, 'reviewer': b'R' * 32}
def sha(b): return hashlib.sha256(b).hexdigest()

root = Path(tempfile.mkdtemp(prefix='recovery-min-'))
db = root / 'catalog.db'
data = b''.join(bytes(((p * 131 + i * 17 + 7) & 0xff) for i in range(PAGE))
                for p in range(16))                      # 64 KiB = 两组
(root / 'release.bin').write_bytes(data)
rel = Releases(db, {CHANNEL: Policy(keys, 2)})
rel.publish(CHANNEL, 'v1', root / 'release.bin',
            {n: proof(k, CHANNEL, 'v1', sha(data)) for n, k in keys.items()})

manifest, pages = rel.capture_recovery(CHANNEL)         # 完好时制备
manifest = json.loads(json.dumps(manifest))             # 清单可存成 JSON
print('saved recovery bytes:',
      sum(len(p) for group in pages for p in group))    # 2 组 × 2 页 × 4 KiB

damaged = bytearray(data)
damaged[PAGE:2 * PAGE] = b'\x00' * PAGE                 # 第 1 页损坏
damaged[11 * PAGE:12 * PAGE] = b'\x00' * PAGE           # 第 11 页损坏
conn = sqlite3.connect(db)
conn.execute('UPDATE active SET contents=? WHERE channel=?', (bytes(damaged), CHANNEL))
conn.commit(); conn.close()

calls = []
def read_recovery(group, slot):
    calls.append((group, slot))
    if (group, slot) == (0, 0):
        return b'\xff' * PAGE            # 冷页摘要错误 → 改取同组另一序号
    return pages[group][slot]            # 缺页则返回 None

repaired = Releases(db, {CHANNEL: Policy(keys, 1)})
print(repaired.repair_active(manifest, read_recovery))  # ('v1', 整件摘要)
print(calls)                                            # [(0,0),(0,1),(1,0)]
assert repaired.read(CHANNEL) == ('v1', data)
```

何时应重新捕获：

- 活动修订名、活动正文实际字节或完整背书映射任一变化（普通 `publish`、`activate_delta` 等）后，旧清单已不属于当前活动制品，修复会报 `stale_release`；此时应以当前活动制品重新 `capture_recovery`，不要用旧恢复页覆盖。
- 冷存储中同组恢复页已缺失或损坏到无法在两次读取内凑齐所需页数时，重新制备（或从备份恢复冷存储）后再修复。
- 修复成功后无需重新捕获即可重试；对已完好制品再次 `repair_active` 不访问冷存储、不写入。

## 定额回滚保留点（`retain_point` / `drop_point` / `restore_point`）

边缘节点发布错误版本时，值班人员需要把一组相关通道一起切回发布前保存的版本。节点上有一块调用方自持的专用分页介质，只提供固定数量的 4 KiB 槽（整数属性 `slots`，8..4096）以及 `read(slot) -> bytes`、`write(slot, data)`。三个新接口串行使用，普通 `publish`/`read` 可由其他 `Releases` 实例并发进行（包括在介质回调里完成）。

介质的耐久责任完全在调用方：每次 `write` 恰好一页，返回前该次写入必须已持久且整槽生效；失败的写抛 `OSError` 且不得改变该槽；进程可能在任意一次持久写之后退出；`read` 可能抛 `OSError` 或返回内容错误的页。库只在 SQLite 里记录“哪个槽属于哪个点的哪一页”等元数据，**保留点正文只能持久保存在这块介质上**，库与其他任何位置都不暂存正文。重开目录时可换一个访问同一介质的新对象。

### 保留（`retain_point(point, channels, media)`）

- `point` 是调用方选定的非空名称，UTF-8 字节数 ≤ 128；同一目录至多 128 个点，同名已存在报 `point_exists`，绝不覆盖。`channels` 是 1..16 个互不相同的非空通道名（同样 ≤128 UTF-8 字节）。
- 各通道的修订、实际正文与背书取自**同一个固定 SQLite 读视图**，先用当前实例各通道的 `Policy` 按原 `proof` 规则核验；缺实例策略或缺活动记录报 `missing_channel`，策略拒绝报 `policy_rejected`。
- 制品长度必须是 4 KiB 的正整数倍且不超过 `MAX_BYTES`；背书登记名同样 ≤128 UTF-8 字节、至多 32 项、标签为 64 位小写十六进制。不满足新接口记录范围报 `ValueError`。
- 每页正文占用一个介质槽保存原始页字节，不同点之间绝不共用槽；空闲槽不连续也必须能用。只要未占用槽足够且点数未达上限就须成功，否则报 `no_capacity` 并保留已有点。
- 全部正文耐久写返回之前，新点在目录中不可见：元数据在最后一个 SQLite 事务里一次提交。写入失败或进程退出后重开，未成功的点不可回切、也不占用后续容量（其遗留在介质上的页所在槽按空闲处理，可被再次分配）；已有点的身份、内容与回切能力连续保持。
- 成功返回按通道名排序的 `((channel, revision, digest, size), ...)`，摘要是完整实际正文的 SHA-256 小写十六进制；之后活动目录怎么变都不影响保留点。

### 释放（`drop_point(point, media=None)`）

- 只更新 SQLite 目录、释放该点占有的全部槽位记录，**不需要介质在线、不读写介质**，也不影响活动制品。点存在返回 `True`，否则 `False`。释放后可能只剩零散空槽，下一次保留按实际未占用槽分配。

### 回切（`restore_point(point, expected, media)`）

- `expected` 是 1..16 个通道到 `(revision, digest)` 的字典：修订沿用 `publish` 的非空字符串约束，摘要是 64 位小写十六进制。点不存在报 `missing_point`；字典通道集合与该点不完全一致报 `members_mismatch`。
- 回切开始前从真实目录核对每个通道活动记录的修订与实际正文摘要，不存在或有差异报 `stale_active`，**不读取介质、不改活动目录**。允许回到较早修订，也允许两个不同正文共用同一修订名（按实际摘要区分）。
- 之后读取保留点各通道正文，核对实际长度、逐页摘要与整件摘要：介质页缺失、长度错误或摘要不符报 `archive_mismatch`；介质/ SQLite 错误原样传播。全部正文确认完好后，再用回切实例各通道 `Policy` 与原 `proof` 规则核验原背书，任一通道被拒即整体报 `policy_rejected`，其他通道也不切换。
- 介质读取期间不持有阻塞普通 `publish` 的写锁。最终在同一个 SQLite 提交边界（`BEGIN IMMEDIATE`）重新核对整组 `expected`，然后一起替换各通道的活动正文、修订与原背书；期间另一运维的发布若使任一通道与 `expected` 不符，整体报 `stale_active`，谁都不覆盖。
- 成功回执结构与保留时相同；**不消费保留点**，重试仍按本次传入的 `expected` 重新核对身份。回切不变更其他通道与差分进度，之后普通 `read`/`read_batch` 按原规则读到回切结果。

新增异常 `RollbackDenied(AdmissionDenied)` 只带字符串 `.reason`，取值：`missing_channel`、`point_exists`、`no_capacity`、`missing_point`、`members_mismatch`、`stale_active`、`archive_mismatch`、`policy_rejected`。除调用方在介质回调中自己完成的发布外，任何失败都不更改活动目录；旧格式活动记录与差分激活的活动记录都可以保留和回切。

### 最小可运行例子

仓库内 `rollback_example.py` 是覆盖保留、冲突拒绝、重新确认后回切与释放的完整脚本，`python3 -B rollback_example.py`。下面是最小骨架：

```python
import hashlib, tempfile
from pathlib import Path
from admission import Policy, Releases, RollbackDenied, proof

PAGE = 4096
def sha(b): return hashlib.sha256(b).hexdigest()

class PageMedia:                       # 介质：每页一个槽，耐久由本类负责
    def __init__(self, slots):
        self.slots = slots
        self._pages = {}
    def write(self, slot, data):
        assert len(data) == PAGE       # 整页、返回前已持久、失败抛 OSError
        self._pages[slot] = bytes(data)
    def read(self, slot):
        return self._pages[slot]

root = Path(tempfile.mkdtemp(prefix='rollback-min-'))
key = b'B' * 32
rel = Releases(root / 'catalog.db', {
    ch: Policy({'builder': key}, 1) for ch in ('east', 'west')})
bodies = {}
for channel in ('east', 'west'):
    body = bytes((i * (7 if channel == 'east' else 11) + 1) & 0xff
                 for i in range(PAGE))
    bodies[channel] = body
    item = root / f'{channel}.bin'
    item.write_bytes(body)
    rel.publish(channel, 'v1', item,
                {'builder': proof(key, channel, 'v1', sha(body))})

media = PageMedia(8)
print(rel.retain_point('before-change', ['east', 'west'], media))   # 保留点
# ... 发布新版本后，值班人员先确认要替换的当前活动身份：
expected = {ch: ('v1', sha(bodies[ch])) for ch in ('east', 'west')}
try:
    rel.restore_point('before-change', expected, media)
except RollbackDenied as denied:
    if denied.reason == 'stale_active':
        # 冲突后如何重新发起：用当前真实活动身份重新确认，再原样回切。
        current = {}
        for channel in ('east', 'west'):
            revision, data = rel.read(channel)
            current[channel] = (revision, sha(data))
        rel.restore_point('before-change', current, media)
    else:
        raise
print(rel.read('east'), rel.read('west'))   # 已是保留点里的原始字节
# 何时释放：确认不再需要该回退点（新版本已稳定）后释放，槽位立即回收；
# drop 只改目录、不访问介质，介质离线也能执行。
assert rel.drop_point('before-change') is True
assert rel.drop_point('before-change') is False
```

### 崩溃、容量与并发要点

- 一次保留的所有介质页写完、元数据事务提交之前，点对外不可见；崩溃后重开，`retain_pages` 中没有该点的任何槽位记录，因此这些介质槽自动按空闲回收，不会计入容量。已提交点的槽位记录是槽位分配的唯一权威来源。
- 8 槽介质上保存四个各占两槽的点后，释放两个其槽位不构成单一连续区间的点，剩余四个离散空槽仍能一次容纳一个四页的新点；满额后再存新名称报 `no_capacity`，旧点与其字节仍可整体回切。
- `restore_point` 的两次身份核对（读介质前、提交边界内）保证事故处理中不会覆盖另一位运维刚发布的更新：读到 `stale_active` 时，先用普通 `read` 取得当前真实修订与摘要重新确认，再带着新的 `expected` 重发同一保留点即可，保留点本身不被消费。
- 实跑验收见 `python3 -I /workspace/verify/acceptance_rollback.py`：打印实际释放槽、四次“持久写后、`write` 返回前”中断后仍可回切的点与槽位实际复用结果，以及策略拒绝、并发发布拒绝和最终双通道 `read_batch` 交付的实际活动修订与摘要。


维护窗口只够发送少量 4 KiB 变更页时，发布方通过可信通道给出一个 `offer`（通道、基准/目标修订名、两份完整制品的 SHA-256、共同长度 `size`、至多 16 个变更页的页号与目标页摘要、至多 32 个目标背书标签）。接收端把已验证页持久化到调用方提供的 `work_dir`，把 `offer` 身份与确认进度保存在同一个 SQLite 目录；激活时用本次实例的 `Policy` 重新核验完整目标字节与目标背书，再在一个提交边界内原子切换。

新增异常 `DeltaDenied(AdmissionDenied)` 带有字符串 `reason`，页级错误还带 `page`：

| reason | 触发 | 进度是否保留 |
| --- | --- | --- |
| `transfer_conflict` | 本通道已有另一份身份不同的待激活 `offer` | 原进度保留 |
| `stale_base` | 活动制品的实际修订/长度/摘要与 `base_*` 不符（含缺少活动记录） | 保留，等待 `discard` 或新 `offer` |
| `page_mismatch` | 页提前结束、有额外字节或摘要不符（异常 `.page` 为页号） | 此前确认的页保留，失败页不入库 |
| `source_error` | 页源流抛 `OSError`（异常 `.page` 为页号） | 同上 |
| `incomplete` | 激活时仍有变更页未确认 | 保留 |
| `target_mismatch` | 用基准+已确认页重建的完整字节不等于 `target_digest` | 保留 |

参数形状非法（布尔整数、越界页号、重复/越界 piece、超过 16 项、文本超长等）一律抛 `ValueError`；`Policy.verify` 失败沿用原来的 `AdmissionDenied`，不包装。

### 可运行的最小例子

下面的脚本保存在含 `admission.py` 的目录即可运行（仓库内的 `delta_example.py` 是带短读、重启查询和 stale→discard 续做的完整版本，`python3 -B delta_example.py`）：

```python
import hashlib, tempfile
from pathlib import Path
from admission import Policy, Releases, proof

PAGE = 4096
keys = {'builder': b'B' * 32, 'reviewer': b'R' * 32}
channel = 'edge'

def sha(b): return hashlib.sha256(b).hexdigest()

root = Path(tempfile.mkdtemp(prefix='delta-min-'))
db, work = root / 'catalog.db', root / 'work'
work.mkdir()

base = bytes((i * 7 + 3) & 0xff for i in range(PAGE))          # 最小 4 KiB 制品
target = bytes((b ^ 0x5a) for b in base)                       # 整页都是变更页
(root / 'base.bin').write_bytes(base)
Releases(db, {channel: Policy(keys, 1)}).publish(
    channel, 'v1', root / 'base.bin',
    {'builder': proof(keys['builder'], channel, 'v1', sha(base))})

offer = {
    'channel': channel, 'base_revision': 'v1', 'target_revision': 'v2',
    'base_digest': sha(base), 'target_digest': sha(target), 'size': PAGE,
    'pages': {0: sha(target)},
    'attestations': {n: proof(k, channel, 'v2', sha(target)) for n, k in keys.items()},
}

class PageSource:  # 只前向读、允许短读；接收端不会回卷或关闭它
    def __init__(self, data): self.data, self.pos = data, 0
    def read(self, n):
        if self.pos >= len(self.data): return b''
        chunk = self.data[self.pos:self.pos + min(n, 7)]   # 每次最多 7 字节
        self.pos += len(chunk); return chunk

rel = Releases(db, {channel: Policy(keys, 2)})
print('confirmed:', rel.receive_delta(offer, [(0, PageSource(target))], work_dir=work))
print('activated:', rel.activate_delta(offer, work_dir=work))
fresh = Releases(db, {channel: Policy(keys, 2)})             # 不知道 work_dir/offer
print('read back:', fresh.read(channel)[0], sha(fresh.read(channel)[1]) == sha(target))
```

### 进程退出后如何接续

- 数据库路径与 `work_dir` 在重启前后保持不变（`work_dir` 是调用方的本地专用目录）。已确认页先以 `fsync` 落盘到 `<work_dir>/delta/<offer_id>/<页号>.page`，确认行随后在 SQLite 提交；`after_confirm(页号)` 只在这两步完成后调用，因此回调里 `os._exit`/杀进程也不会丢确认。
- 新进程用同一个 `database` 构造新的 `Releases` 即可：
  - 还缺页：再次调用 `receive_delta(offer, pieces, work_dir=work_dir)`。返回值是全部已确认页的升序元组；已确认页即使再次出现在 `pieces` 中也会直接保留，且**不会调用其 `source.read`**（可据此做“零读取”校验）。`pieces=[]` 可只查询进度。
  - 页已收齐：不需要任何源，直接 `activate_delta(offer, work_dir=work_dir)`；它会从活动基准与 `work_dir` 中的页重建完整目标、校验 `target_digest` 和本次实例 `Policy` 的目标背书。
- 激活成功后待激活记录被消费、`work_dir` 中该 `offer` 的暂存页被清理；同一 `offer` 再次激活走幂等路径：用当前实例策略重新核验实际字节与**存储的**背书，成功返回同一 `(修订, 摘要)`；换一个拒绝该目标签署者的策略实例，幂等激活仍会抛 `AdmissionDenied`，且不会把旧核验结果当作当前结果。

### 何时丢弃进度、重做差分

- 收到 `stale_base`：说明两次差分之间活动制品已被普通 `publish`（或其他写入）换成了修订名/长度/摘要任一不符的制品——即使旧 `offer` 的页已收齐也无法重建目标。保留独立发布的结果，调用 `discard_delta(offer, work_dir=work_dir)`（仅当通道内待激活身份与该 `offer` 完全一致时删除其进度与暂存并返回 `True`，否则 `False`；不改活动制品），然后以**当前活动制品**为基准重新生成 `offer` 再传。
- 收到 `transfer_conflict`：该通道已有另一份待激活 `offer`。应继续使用现存那份；若确定要换身份，先 `discard_delta` 旧身份（或让旧身份激活/失效），再接收新 `offer`。
- 激活时 `AdmissionDenied`（策略拒绝目标背书）不是传输失败：进度与暂存都保留。换到能验证三份（或相应数量）目标背书的 `Policy` 配置实例，对同一份 `offer` 直接重试 `activate_delta` 即可；新策略不必认可基准的历史背书。
- 页级 `page_mismatch`/`source_error` 后，只需重发失败页（及任何缺失页）；此前确认的页无需重传。

### 空间与并发要点

- 差分期间 SQLite 只写 `offer`/进度等小元数据（WAL 为数十 KiB 量级），页字节放在 `work_dir`；激活提交对 `active.contents` 做等长 BLOB 页交换（仅覆盖变更区域对应的 SQLite 页），修订与背书放在小表 `active_meta` 并在同一事务生效，避免随修订/背书变化重写整条 1 MiB 溢出链。
- 验收在 Linux 本地 4 KiB 页 WAL 库上，从原版活动记录出发、首次接收前把 WAL 截断为零并让独立连接持有旧读视图到提交结束；在“确认后、失败返回/进程退出后、`before_commit` 回调中、提交成功后”采样 `WAL 字节 + 主库相对截断起点的正增长 + work_dir 普通文件逻辑字节`，1 MiB/五页场景实测峰值约 97 KiB，低于 384 KiB 上限（详见 `/workspace/verify/acceptance.py` 的运行输出）。
- `before_commit()` 在目标字节与背书已准备、事务尚未提交、普通 `read` 仍只见旧版时调用；回调可读旧制品、抛 `OSError` 或直接结束进程，异常原样传播，回滚后旧制品与已确认页仍可用。
- 普通 `read` 在没有 `work_dir`、不知道 `offer` 的独立新实例上即可读到差分激活后的完整活动制品；之后原 `publish` 仍可替换它，其他通道不受影响。旧格式目录（只有原版 `active` 表）可直接打开使用。

## 多通道批次交付（`Releases.read_batch`）

边缘部署器一次领取多个通道的活动制品作为一个部署批次。`read_batch(channels, sink, *, work_dir)` 让批次内所有通道的**修订、正文与背书来自同一个真实 SQLite 读视图**：入口在一次显式 `BEGIN` 读事务内固定快照，先按本次读取的实际字节计算 SHA-256，用本实例各通道的 `Policy` 与原有 `proof` 规则核验该视图中该通道、实际修订与摘要的存储背书，再做跨通道的全局名额分配。

参数与范围：

- `channels` 是 1–64 个互不相同的通道名序列；每个名字是非空 `str` 且 UTF-8 字节数 ≤ 128；传入顺序不影响结果（回执按 Python 字符串序排列）。`str`/`bytes` 不会被当作字符序列。
- `work_dir` 是调用方提供的**已存在**本地专用目录，本次调用独占；本入口不向其中暂存正文（BLOB 按通道逐个读取、切成 ≤64 KiB 段直接交给 `sink`），成功或失败返回后该目录都没有本入口留下的普通文件。
- 参与批次的每个 `Policy` 至多 32 个登记签名者（名字同样 ≤128 UTF-8 字节）；每条活动记录至多 32 份背书；制品沿用 `0..MAX_BYTES`（含空制品）。上述范围或通道/目录参数不合法一律 `ValueError`。

全局批准规则：

- 候选凭据 = 签名有效且仍在本实例 `Policy` 信任范围内的登记名；不同通道内**原始密钥字节相同即为同一凭据**（同一 HMAC 密钥在不同通道登记成不同名字，也只能占一个名额）。
- 每个通道恰好分到其 `Policy` 阈值数量的登记名；一份凭据在整个批次至多占一个名额。通道内 `Policy` 构造已保证各登记名密钥字节互不相同。
- 存在多个可行完整分配时，把各通道升序 `signers` 元组按回执通道顺序组成嵌套元组，取**字典序最小**者（逐位置“取仍能完成全局分配的最小名字 + 二分凭据最大流可行性”）。
- 成功回执为 `((channel, revision, digest, size, signers), ...)`；`signers` 是该通道分到的登记名升序元组；同一个回执对象既返回又传给 `sink.commit(receipt)`。只有实际验证成功的承诺进入回执。

新增异常 `BatchDenied(AdmissionDenied)` 带 `reason` 与 `channel`：

| reason | channel | 触发 |
| --- | --- | --- |
| `missing_channel` | 通道名（排序中第一个失败） | 所请求通道没有实例 `Policy`，或固定视图中没有活动制品 |
| `insufficient_signers` | 通道名（排序中第一个失败） | 该通道有效候选凭据数小于其阈值（例如背书由另一实例的密钥签发、当前实例无法核验） |
| `shared_credential` | `None` | 每个通道单独都满足阈值，但无法做出凭据互不重复的全局分配 |

多个通道同时局部失败时，报告通道 Python 排序中第一个失败及原因。

收货事务 `sink` 协议与失败边界：

- `write(channel, offset, data)`：私下收取一段**非空** `bytes`，每段 ≤64 KiB；严格按回执通道顺序写入，通道内从偏移 0 连续（`offset` 等于该通道已收字节数）；空制品不调用 `write`。
- `commit(receipt)`：一次性向部署器公开此前收取的全部字节与回执；抛异常时收货方保证尚未公开任何部分。
- `abort()`：丢弃私下收取的全部内容；调用方保证它成功。
- 规划/核验/全局分配失败发生在任何 `write` 之前：直接抛 `BatchDenied`/`ValueError`，不调用 `abort`、sink 无任何调用。一旦已经开始 `write` 或 `commit`，任何失败都恰好调用一次 `abort`；`write`/`commit` 抛出的异常以及 SQLite、文件系统异常原样向上传播（不包装）。成功只 `commit` 一次且不调用 `abort`。
- 读视图在整个交付期间保持打开；**在调用 `sink.commit` 之前入口先关闭该读视图**，因此收货方可在 `commit` 内用预先准备的独立空闲连接执行 `PRAGMA wal_checkpoint(TRUNCATE)` 并得到 `busy=0`（对照：读视图未关闭时同一回收返回 `busy=1`）。首段 `write` 回调里另一实例 `publish` 替换后续通道（保留修订名与长度、改字节并重签）不会改变本批固定快照的字节与回执摘要，而普通 `read` 此刻已读到新版本；失败后用新的空 sink 重试，读取的是重试时的目录。
- `read_batch` 不写目录：不改活动制品、不改差分进度/背书，也不创建表或行。旧格式目录（只有原版 `active` 表、无 `active_meta` 行）与经 `activate_delta` 激活的记录都可直接入批。
- 流式 + 单通道 1 MiB 瞬时驻留使进程高水位 RSS 增量远低于 16 MiB：`/workspace/verify/acceptance_batch.py` 用 48 个各 1 MiB 通道（首段回调替换末尾通道）实测 ru_maxrss/VmHWM 增量约 3–5 MiB，768 个 64 KiB 段逐段增量哈希与计数全部对账，commit 内回收 `busy=0`，`work_dir` 回调采样峰值与结束后均为 0 普通文件。

### 最小可运行例子（收货方暂存 / 成功公开 / 拒绝丢弃）

把下面脚本存为含 `admission.py` 的目录下的 `batch_min.py`（仓库内的 `batch_example.py` 是覆盖成功、`shared_credential`、`write` 失败 abort 三条路径的完整版本，`python3 -B batch_example.py`）：

```python
import hashlib, tempfile
from pathlib import Path
from admission import BatchDenied, Policy, Releases, proof

def sha(b): return hashlib.sha256(b).hexdigest()

root = Path(tempfile.mkdtemp(prefix='batch-min-'))
db, work = root / 'catalog.db', root / 'work'
work.mkdir()
K_SAFE, K_SHARED, K_OTHER = b'S' * 32, b'X' * 32, b'C' * 32

# alpha 有两个签署名：a-safe 用独立密钥，a-shared 与 beta 的 b-shared 同密钥。
policies = {
    'alpha': Policy({'a-safe': K_SAFE, 'a-shared': K_SHARED}, 1),
    'beta':  Policy({'b-shared': K_SHARED}, 1),
}
rel = Releases(db, policies)
a_data, b_data = b'alpha payload' * 100, b'beta payload' * 100
(root / 'a.bin').write_bytes(a_data); (root / 'b.bin').write_bytes(b_data)
rel.publish('alpha', 'v1', root / 'a.bin', {
    'a-safe': proof(K_SAFE, 'alpha', 'v1', sha(a_data)),
    'a-shared': proof(K_SHARED, 'alpha', 'v1', sha(a_data))})
rel.publish('beta', 'v1', root / 'b.bin',
            {'b-shared': proof(K_SHARED, 'beta', 'v1', sha(b_data))})

class SpoolSink:
    """收货事务：分段写入自己的私有暂存文件并增量哈希；commit 才公开。"""
    def __init__(self, private):
        self.spool = Path(private) / 'spool'; self.delivered = Path(private) / 'delivered'
        self.spool.mkdir(parents=True); self.delivered.mkdir(parents=True)
        self.handles, self.hashers, self.counts = {}, {}, {}
        self.aborts = 0
    def write(self, channel, offset, data):
        assert data and len(data) <= 64 * 1024
        if channel not in self.handles:
            h = (self.spool / f'{channel}.part').open('w+b')
            self.handles[channel] = h; self.hashers[channel] = hashlib.sha256(); self.counts[channel] = 0
        h = self.handles[channel]; h.seek(offset); h.write(data)
        self.hashers[channel].update(data); self.counts[channel] += len(data)
    def commit(self, receipt):
        for ch, rev, digest, size, _signers in receipt:   # 一次性校验并公开
            assert self.counts[ch] == size and self.hashers[ch].hexdigest() == digest
            h = self.handles.pop(ch); h.flush(); h.close()
            (self.delivered / f'{ch}-{rev}.bin').write_bytes((self.spool / f'{ch}.part').read_bytes())
            (self.spool / f'{ch}.part').unlink()
        print('committed:', [(r[0], r[4]) for r in receipt])
    def abort(self):                                         # 丢弃全部私下内容
        self.aborts += 1
        for h in self.handles.values(): h.close()
        self.handles.clear()
        for p in self.spool.glob('*.part'): p.unlink()

sink = SpoolSink(root / 'receiver')
receipt = rel.read_batch(['beta', 'alpha'], sink, work_dir=work)   # 乱序无妨
print('receipt:', receipt)
assert receipt[0][4] == ('a-safe',) and receipt[1][4] == ('b-shared',)  # a-shared 会抢走 beta 的唯一凭据
assert (sink.delivered / 'alpha-v1.bin').read_bytes() == a_data

# 再加一个唯一凭据也等于 K_SHARED 的 gamma：beta 与 gamma 无法同时占名额。
g_data = b'gamma'; (root / 'g.bin').write_bytes(g_data)
policies['gamma'] = Policy({'g-alias': K_SHARED}, 1)
rel2 = Releases(db, policies)
rel2.publish('gamma', 'v1', root / 'g.bin',
             {'g-alias': proof(K_SHARED, 'gamma', 'v1', sha(g_data))})
denied = SpoolSink(root / 'receiver-denied')
try:
    rel2.read_batch(['alpha', 'beta', 'gamma'], denied, work_dir=work)
except BatchDenied as e:
    print('denied:', e.reason, e.channel)          # shared_credential None
    assert e.reason == 'shared_credential' and e.channel is None
assert denied.aborts == 0 and not list(denied.spool.glob('*.part'))  # 分配失败在 write 之前
```

运行与回归：

```sh
python3 -B -m unittest -v                      # 原 18 个 + test_batch.py 15 个 + test_recovery.py 21 个 + test_rollback.py 39 个 + test_image.py 20 个
python3 -B demo.py
python3 -B delta_example.py
python3 -B batch_example.py
python3 -B recovery_example.py
python3 -B rollback_example.py
python3 -I /workspace/verify/acceptance_rollback.py  # 定额回滚两场景实跑
python3 -I /workspace/verify/acceptance_batch.py     # 任务书三场景实跑与 RSS 测量
python3 -B image_min.py                             # 离线镜像最小例子（见下）
python3 -I acceptance_image.py                      # 镜像组装与现场读取实跑
```

## 边缘离线介质镜像（`Releases.build_image` / `MountedImage`）

同一块只读介质要同时服务两种现场环境（例如 `arm` 与 `x86`）：它们各自只需要自己的根组件及其声明的兼容提供方。`build_image` 从 `Releases` 目录取出已核验的候选项，按配置组装命名空间并把不同内容的整页去重写入介质；现场程序只凭一份可经 JSON 往返的描述 `descriptor` 和“按槽读取”的回调，就能按配置与路径读取指定字节区间，不需要原目录、制品、密钥或网络。

### 从已批准组件组装（`Releases.build_image`）

`build_image(channels, profiles, image_path, *, slots, work_dir) -> descriptor`：

- `channels` 是 1–8 个互不相同的候选通道名；所有候选**经由既有的 `read_batch` 入口**在同一固定 SQLite 读视图内取字节并按各通道 `Policy` 与原有 `proof` 规则核验，跨通道凭据规则照旧。任一候选被拒（缺通道、签名不足、凭据冲突）时原异常（`BatchDenied` 等）原样向上传播，不产生镜像。
- `profiles` 是 1–2 个配置名到 1–4 个根通道名的字典；根必须属于候选通道。配置名与通道名非空且 UTF-8 字节数 ≤ 128。
- `slots` 是介质容纳的 4 KiB 槽数，取 1–512 的整数（`bool` 不被接受）。`image_path` 的父目录必须存在、目标必须尚不存在；`work_dir` 是调用方独占的已存在空目录，成功或失败后仍为空。
- 每个通道的已签署正文是一份 UTF-8 JSON 对象，**恰好**含 `requires` 与 `files`：
  - `requires`：至多 3 项，每项是 1–4 个不同候选通道名的列表，表示“该依赖可由其中任一提供方满足”。
  - `files`：至多 16 个文件；键为相对 POSIX 路径（≤128 字节、每段只含 ASCII 字母数字 `_ - .`、段非空且不是 `.`/`..`），值为**标准 Base64** 编码的原始内容。每文件解码后 1–16 个整页，每组件合计 ≤64 页。
  - 重复 JSON 字段、非法内容、越界参数或路径一律 `ValueError`。
- 解析与选择：从每个配置的根出发，每个已选组件的每项依赖必须指定一个声明的提供方，沿这些关系**从根可达**的组件才属于该配置；同一组件可同时满足多项依赖或共同依赖。所选组件贡献的路径合为该配置的命名空间：同一路径内容相同可合用，内容不同则组合不可用；文件路径同时是另一文件的父路径也不可用。不同配置的同一路径可有不同内容。
- 若某配置**没有任何**可用提供方组合（全部内容冲突或父子路径冲突），报 `ImageDenied.reason = 'namespace_conflict'`，不产生镜像。
- 选定组合后，同一逻辑页内容的字节在跨文件、组件、配置间**共用同一物理槽**。只要存在一组组合、其所有可见文件中不同内容的整页数 ≤ `slots`，就必须成功（实现也允许更紧凑表示并自选合格提供方）；命名空间有解却装不下时报 `ImageDenied.reason = 'no_capacity'`。
- 镜像由完整 4 KiB 槽组成，实际大小 = 不同内容页数 × 4096，最多 `slots * 4096`（所有配置都无文件时为 0 字节）。先写同目录临时文件再 `os.replace` 到 `image_path`，读完、选好、写完整份镜像前目标路径不可见；任何拒绝或文件操作失败都不留下部分目标，文件系统异常原样传播。
- 返回的 `descriptor` 可 JSON 往返，含：`format`（`edge-image-v1`）、`image_size`（镜像实际字节数）、`profiles`（配置名 → `channels`：所选组件通道升序列表，`files`：路径 → `[size, 完整实际文件 SHA-256 小写十六进制]`）、`index`（每个可见路径按逻辑页的 `[槽号, 页 SHA-256]` 路由）。`index` 只存路由/摘要/定位；文件正文与任何可还原编码只存在于镜像槽中。描述转成 UTF-8 JSON 后 ≤256 KiB。

### 现场按配置读取（`MountedImage`）

`MountedImage(descriptor, read_slot)`，`read_slot(slot)` 由现场提供：槽号从零开始，只能访问 `image_size` 内的槽，返回该槽的 4096 字节。构造时不读介质，也不需要原目录、制品、密钥或网络。

`read(profile, path, offset, size) -> bytes`：

- `offset` 为非负整数、`size` 为 1–4096 的整数（`bool` 不被接受），区间必须完全位于文件内。未知配置 → `profile_missing`；配置内无此文件 → `path_missing`；合法数值但区间越界 → `range_invalid`。以上三种都在调用 `read_slot` **之前**判定，槽读取次数为 0。畸形参数或描述抛 `ValueError`。
- 任何合法区间至多调用两次 `read_slot`（跨文件逻辑页时最多两页）。返回前用描述中的页摘要核验实际取得的槽字节属于该配置所选的文件与位置。
- 槽返回错误长度或数据无法通过内容验证 → `ImageDenied.reason = 'image_mismatch'`，不给部分结果；`read_slot` 抛 `OSError` 时原样传播。
- 新增异常 `ImageDenied(AdmissionDenied)` 只带字符串 `.reason`：`namespace_conflict`、`no_capacity`、`profile_missing`、`path_missing`、`range_invalid`、`image_mismatch`。原有目录入口（`publish`/`read`/`read_batch` 等）及其行为保持不变。

### 最小可运行例子

仓库内 `test_image.py` 覆盖组装、分享、拒绝与现场读取的各条路径；下面的脚本保存到含 `admission.py` 的目录直接 `python3 -B image_min.py` 即可运行：

```python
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
```

现场约定：

- 把 `descriptor` 经可信分发渠道送到现场并做 JSON 往返，用 `read_slot` 读取实际镜像槽即可挂载；同一份镜像可同时供两种配置，各自只打开自己组装出的路径。
- `read_slot` 抛 `OSError`（介质离线、读失败）时原样向上传播：由现场重试或更换介质，不要当作内容错误。
- 槽返回长度不对或数据与描述不符时报 `image_mismatch` 且不返回部分结果：此时介质已损坏，应改用另一副本或重新部署；恢复正常槽后可用新的 `MountedImage` 实例继续读取。
- 描述只含摘要与槽路由，不含正文，可安全随镜像一起分发；正文与任何可还原编码都只在镜像槽里。

## 边缘发布目录的本机服务在线换代（`RolloutService`）

边缘节点从 `Releases` 目录读取已签署配置，用独立工作进程在一个本机 Unix 流式套接字上服务；更新配置时，已经分给旧进程的会话可能还在发送请求。`RolloutService` 增加一个在线换代入口：同一个监听套接字从首次成功启动用到关闭、绝不重新绑定；新配置只有在候选进程 `prepare` 成功、且最终从**新的真实 SQLite 读视图**核验目录仍批准这份实际配置后才接手新会话。候选失败时值班人员继续使用旧服务，客户端在原连接上收到首请求答复。目标环境为 Linux + Python 3.11+ + 标准库 + 本地 SQLite WAL，无第三方包。

### 入口与参数

```python
from admission import RolloutService, RolloutDenied

with RolloutService(releases, channel, socket_path, worker_module,
                    *, max_sessions=2, ready_timeout=5.0) as service:
    revision, digest = service.replace()
```

- `releases`：运行中的 `Releases` 实例；核验沿用它的 `Policy`、`proof` 规则与 `MAX_BYTES`。
- `channel`：非空 `str`，UTF-8 ≤ 128 字节。
- `socket_path`：父目录已存在、当前不存在且未被占用的 AF_UNIX 路径，编码后 ≤ 100 字节；进入 `with` 时绑定监听，正常退出时删除本次建立的路径。
- `worker_module`：调用环境可导入的可信 Python 模块名（点分标识符，≤ 128 UTF-8 字节）；第一代与每次候选都是一个新的操作系统进程，按同一模块名导入。
- `max_sessions`：`type is int` 且取 1..8，布尔不接受；`ready_timeout`：有限数值取 0.1..30 秒，布尔/NaN/Inf 不接受。非法参数一律 `ValueError`。

### 工作模块契约（`prepare` / `serve`）

模块只需提供两个函数；仓库内 `rollout_worker_example.py` 是带行协议与确定性验收钩子的参考实现，`rollout_min_example.py` 可直接运行：

```python
# rollout_worker.py —— 调用方提供的可信工作模块
import os
import json

def prepare(channel, revision, digest, data):
    # data 就是本次核验通过的实际配置 bytes（<= MAX_BYTES）。
    # 正常返回上下文即“准备成功”信号，服务随后做最终目录核验并决定准入。
    # prepare 抛异常 / 进程在返回前退出 -> replace 报 prepare_failed；
    # 超过 ready_timeout 仍未返回 -> prepare_timeout（候选被清理）。
    return {'pid': os.getpid(), 'revision': revision, 'digest': digest}

def serve(context, conn):
    # conn 是一条已经分给本代的阻塞 socket.socket；可在同一连接上处理多个
    # 请求；多条连接可能并发分给本代，模块可自行用线程并发使用 context。
    stream = conn.makefile('rwb')
    for line in stream:
        req = json.loads(line)
        stream.write((json.dumps({
            'pid': context['pid'], 'rev': context['revision'],
            'digest': context['digest'], 'ok': True}) + '\n').encode())
        stream.flush()
    # serve 返回或抛异常后，服务关闭该连接并释放一个会话名额。
```

服务与每代工作进程之间用一条 `socketpair` 控制通道：`prepare` 返回后工作进程发 `ready`；客户端连接经 `SCM_RIGHTS` 把已接受的 FD 交给被选中的代；`serve` 结束后工作进程回 `done` 释放名额；换代时旧代收到 `Q`，等原有会话结束后自行退出并被回收。

### 换代判定与 `RolloutDenied`

`replace()` 由服务控制线程串行执行，返回当前在役身份 `(revision, digest)`，`digest` 为实际正文的 SHA-256 小写十六进制：

1. 开始时在**一个显式开启的 SQLite 读事务**里取该通道的修订、实际正文与完整背书（旧格式 `active` 行与差分激活的 `active_meta`+`active` 都经 `Releases._current_identity` 同一快照），用本实例 `Policy` 按原 `proof` 核验。缺记录抛原 `KeyError(channel)`，背书被拒抛原 `AdmissionDenied`；二者都发生在启动候选之前，现有服务不受影响。
2. 目录身份与当前工作进程身份相同 → 直接返回该 `(revision, digest)`，不启动候选。
3. 已存在一个仍在排空的旧代（全服务最多“当前代 + 一个等候旧会话结束的旧代”共两代）而本次要切到另一个身份 → `RolloutDenied('draining')`，当前代照常服务。
4. **先暂停新会话分配**，再 fork 候选；核验字节经 fork 内存直接交给 `prepare`。准备期间不持有任何 SQLite 事务或写锁，独立 `Releases` 实例可完成普通 `publish`。
5. 候选 `prepare` 返回后，从**一个全新的真实 SQLite 读视图**重新核验；当前身份不同、记录消失或当前背书被拒 → `RolloutDenied('stale_release')`。最终核验时刻决定准入，之后的发布由下一次 `replace` 处理。
6. 准备抛异常或进程返回前退出 → `prepare_failed`；超过 `ready_timeout` → `prepare_timeout`。候选失败/超时/被拒都杀掉并回收进程、关闭其控制连接；闸门重新打开，此前停放的连接仍分给旧代。SQLite 与套接字错误按原异常传播，失败保持既有服务可用。首次启动失败同样清理本次建立的监听路径与进程。

`RolloutDenied(AdmissionDenied)` 只带字符串属性 `.reason`：`stale_release`、`prepare_failed`、`prepare_timeout`、`draining`。调用方处理范式：

```python
import hashlib
try:
    revision, digest = service.replace()
except KeyError:
    pass  # 目录暂无该通道记录：检查发布链路，旧服务继续
except AdmissionDenied:
    pass  # 本实例 Policy 拒绝当前背书（如签名者被吊销）：更换 Policy/重签后重试
except RolloutDenied as denied:
    if denied.reason == 'stale_release':
        rev, data = releases.read(channel)          # 取准备窗口后的当前真实身份
        revision, digest = service.replace()         # 以当前正文重新发起换代
    elif denied.reason == 'draining':
        pass                                        # 等旧长连接结束、旧代回收后重试
    else:
        pass                                        # prepare_failed/timeout：排查工作模块，旧服务仍在
```

### 同一监听地址上的会话交付与名额

- 监听套接字在进入 `with` 时 `bind`+`listen` 一次，换代不重绑；客户端从首次启动到关闭始终连同一路径。
- 换代开始准备候选前暂停分配新会话，直到选定继续服务的进程；候选准入前收不到任何客户端 FD、也不消费首请求。准备窗口内已连上的连接停在服务的有界队列或内核监听队列（backlog = `max_sessions + 16`，保证监听队列起初为空时至少容纳 `max_sessions + 1` 条已连接等待连接；超出的客户端可被内核背压）。
- 准入成功后，只把此前未分配及随后到达的连接分给新代；拒绝时这些连接全部分回旧代。每个连接的 FD 只经 `SCM_RIGHTS` 交付一次，首请求不丢失、不重复、不错投；已分给旧代的连接及其后续请求始终归属旧进程。
- 名额：从一次 `serve` 开始到结束计一个会话；“服务已从内核接受但尚未分给 `serve`”的连接另计有界停放队列；新旧进程合计的活跃会话与停放连接分别都不超过 `max_sessions`，同一连接只计一次，尚在内核监听队列的不计。旧代未结束的会话仍占全服务名额（跨两代合计）。
- 旧代处理完原有会话后退出并被回收；正常退出 `with` 时关闭停放连接、回收全部服务进程并删除本次建立的套接字路径。运行中当前工作进程突然退出的恢复不在本入口范围内。

### 可直接运行的最小本地示例

`python3 -B rollout_min_example.py`（在含 `admission.py` 与 `rollout_worker_example.py` 的仓库目录运行；也支持 `python3 -I /绝对路径/rollout_min_example.py` 与任意 cwd）。示例用文件钩子制造确定性 prepare 停点，串起：v1 启动并由旧 PID 应答 → 候选停点期间用独立 `Releases` 发布同修订名、同长度、不同正文且重新签署的 v2 → 放行后得到 `stale_release`，已发送首请求的等待连接仍由旧 PID 答复 → 只对目录当前正文再次 `replace` 成功，新连接归新 PID、原连接换代后仍归旧 PID → 退出后套接字路径删除。最近一次真实运行输出（PID 随进程变化，夹具字节的摘要固定）：

```text
[启动] 旧进程 PID=1070 rev=v1 digest=8bf042d67979ea50
[拒绝] candidate PID=1074 被拒: RolloutDenied.reason=stale_release
[目录] 当前实际身份=(v2, 4f3afdc1a4801fa2ddaf55ee27eae6c2661b44758288987cc758ba0c8cf5ff3a)
[等待连接] 未重连即收到旧进程 PID=1070 对 tag=wait-stale 的答复
[换代成功] replace()=(v2, 4f3afdc1a4801fa2...) 新进程 PID=1076
[新连接] 由新进程 PID=1076 交付 rev=v2 digest=4f3afdc1a4801fa2
[原连接] 换代后答复仍来自旧进程 PID=1070
[退出] with 结束后套接字路径存在? False
ROLLOUT MIN EXAMPLE OK
```

### 任务书两场景真实入口验收

`python3 -B /workspace/verify/acceptance_rollout.py`（`python3 -I` 亦可；完整中文输出留存于 `/workspace/verify/acceptance_rollout.output.txt`）以 `max_sessions=2` 走真实入口断言两场景。最近一次实跑的简短中文观察：

- 场景 1（候选 prepare 停点中直接退出）：准备期间第一条旧连接仍由旧进程 **PID=1249** 答复；三条新连接的不同首请求均未交付（服务计数 `active=1 pending=2`）；候选 **PID=1253** 直接退出后 `replace` 报 `prepare_failed`，候选进程被回收且 `served.log` 中候选零会话；三条新连接无需重连各收到旧进程对原首请求的一次答复，PID 序列 `[1249, 1249, 1249]`（候选退出后首请求返回 PID=**1249**）。再保留一条 hold 新会话占满 2 个名额后，另一条会话在名额释放后才进入并得到 PID=1249 答复；按实际连接核对的未分配额度与白盒计数一致。
- 场景 2（同修订异字节）：第二候选 **PID=1260** 的预备身份为 `(v2, 10dc800296b42591…)`；准备期间独立 `Releases` 完成同修订名 `v2`、同长度、不同正文并重新签署的发布，目录实际摘要为 `4189c86a3d170680701fe733ef25b7af97ae1fb1aa6d4a11e2b3b5ccf7d5ae46`；放行 prepare 后报 `stale_release`，保留的等待连接仍由旧 PID=1249 交付，候选零会话并被清理。随后只对目录当前正文发起换代，`replace()` 返回 `('v2', 4189c86a…)`、新进程 **PID=1262**，新进程实际使用正文摘要与目录一致；三条等待连接的答复 PID 序列 `[1262, 1262, 1262]`；第一条旧连接换代后的答复仍来自旧进程 **PID=1249**；跨两代合计 `active(旧=1, 新=1)=2`，旧连接名额仍计入全服务上限；旧连接关闭后旧进程 PID=1249 实际退出并被回收；换代前后监听套接字 `fd=3 inode=8469943` 保持同一对象。`with` 退出后监听路径删除，所有工作进程回收。

回归：`python3 -B -m unittest` 共 130 个用例全部通过（原 115 个 + `test_rollout.py` 15 个）；`demo.py`、`delta_example.py`、`batch_example.py`、`recovery_example.py`、`rollback_example.py`、`image_min.py`、`acceptance_image.py` 均实跑通过；原有 `publish`/`read`、差分激活活动格式、批次、恢复、回滚与镜像接口的行为保持兼容。
