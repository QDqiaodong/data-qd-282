# Threshold release admission

`Releases.publish` reads a small build artifact and checks statements from enough distinct signers trusted for the target deployment channel. Each HMAC-SHA-256 statement authenticates the channel, revision and SHA-256 of the bytes. A successful publish atomically puts the approved bytes and their evidence into a local SQLite channel catalog. An invalid candidate leaves the previous entry intact.

`Releases.read` applies the policy supplied to that reader to the stored artifact and evidence before returning its revision and bytes. An operator can reopen with revised policy and immediately stop a reader from distributing artifacts supported by revoked signers. An admitted artifact is limited to 1 MiB. Each reader owns its policy snapshot. Coordinating rollout to multiple readers is the application's responsibility. HMAC proofs are for a trusted symmetric-key deployment where the verifier holds signing keys. There is no third-party nonrepudiation. The demo uses synthetic bytes and deliberately public fixture keys in a temporary database.

Python 3.9+ and its standard library for the original `publish`/`read` path; the delta entry points below were exercised on Python 3.11 with the stdlib `sqlite3` (SQLite 3.40, Linux local 4 KiB-page WAL). No packages to install.

```sh
python3 -m venv .venv
.venv/bin/python -m pip check
.venv/bin/python -B -m unittest -v
.venv/bin/python -B demo.py
.venv/bin/python -B delta_example.py
```

```text
served=('v1', b'approved bytes') denied=['modified artifact', 'revoked signer']
```

## 差分续传（`receive_delta` / `activate_delta` / `discard_delta`）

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
