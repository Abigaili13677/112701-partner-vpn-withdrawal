# 巡护协作 VPN 的委托撤回与存量会话处置

几个县共用远程运维通道给外包单位处理监测设备。维护合同提前结束时，已接通的会话
可能仍留在双方设备记录里，而承包人在另一县还有未到期委托。本仓库提供一套**离线、
可核查**的服务，把三件事严格分开：

1. **规定状态**（权限部门的委托 / 撤权 / 时限 / 安全区）；
2. **观测状态**（不同网关观察点看到的会话与别名关联、收口佐证）；
3. **同意后的处置差异**（核准范围 vs 执行回传与网关证据，缺确认即未决并追责任）。

目标是：**不停掉全县通道、不影响另一县的合法任务，也不把“撤权登记”当成“实际断开”。**

网关、终端、会话都是合成标识，没有实际接入地址或连接参数，资料均为本地合成记录。
以 Python 3.11.2 运行，**仅标准库、无第三方依赖**。

## 目录与资料

`records/` 中三份材料是相互独立的来源，每份是 JSON 对象数组，`id` 在同一来源内唯一：

- `authority.json`：委托（委托方/范围、承包企业、设备身份、时限）与撤权；
- `observations.json`：各观察点的网关事实，`observed_id` 是会话标识，`relation`
  等字段给出别名之间的**关联依据**；
- `dispositions.json`：处理单、执行团队的停止回报（回执）、收口计划草稿与核准。

报告和观察的时间以各原始记录给出的字段为准；默认核查时刻取资料中“事实类”时间的
最大值（本例为 `received=58`），不会把 `expires=100` 这类截止期限误当成当前时间。

## 快速运行

```sh
python3 -m unittest -v          # 含资料读取测试与全部处置规则测试
python3 records_view.py         # 资料入口：列出来源、id、条数
python3 records_view.py --source authority --offset 0 --limit 2

python3 service.py --text       # 中文核查报告（规定/观测/处置差异/调查/发现）
python3 service.py              # 同一份报告的完整 JSON
python3 service.py --scope county-a --text   # 经办视角：只看本县可核对的内容
python3 service.py --trace end-right          # 追溯迟到回报当时的委托/会话/处理单
python3 service.py --handle     # 内存演示：核准在范围单、拒绝超范围草稿（不写盘）

python3 server.py --port 8765   # 可选的本机 HTTP/JSON 联调服务
```

`records_view.py` 的分页读取行为保持不变；并通过模块级 `__getattr__` 惰性转出
`service` 的 API，因此 `from records_view import analyze` 也可用。

## 种子资料给出的确定结论

在默认时刻 `58`：

- **规定状态**：`contract-A`（county-a / 设备 `v-lap`）已于 `50` 撤权，不可再作为
  续接依据；`contract-B`（county-b / 同一设备 `v-lap`）仍有效至 `100`。同一设备的
  两份委托范围**不会合并**：`v-lap` 此刻能进入 `county-b`（依据 contract-B），但
  **不能**进入 `county-a`，承包账号不能借另一委托扩大原工作范围。
- **观测状态**：`peer-11` 凭 `sess-A-peer` 的 `relation: alpha-q` 与 `alpha-q` 关联为
  同一会话；`alpha-q` 在 `outer` 观察点出现，`beta-q` 在 `inner` 出现，二者互不合并。
- **收口判定**：迟到回报 `end-right`（`at=52, received=58`）显式指向处理单 `stop-1`
  （`for`），其 `seen_id=peer-11` 能凭关联依据落到单内的 `alpha-q`，且
  `confirmed_on=outer` 与会话观察点一致——因此 `stop-1` 被网关证据核查为
  **已收口（closed）**，而不是仅凭撤权登记或仅凭回执文字下结论。
- **登记差异**：`stop-1.state` 仍为 `requested`，与核查结论 `closed` 不一致，且缺少
  安全负责人的核准记录；这是值班要看到并补流程的差异，不影响“网关已佐证收口”的事实。
- **合法任务保留**：`draft-b` 指向仍有效的 `contract-B` 下的 `beta-q`，属于未受撤权
  影响的短期合法任务，标记为 `protected`、**不可核准收口**；`beta-q` 保持开放/保留。
- 干净种子没有未决调查；所有无法确认的变体（未知 `seen_id`、站点不符、疑似别名但无
  `relation` 依据等）都会保持 **pending** 并进入调查队列、分派责任。

## 关键规则如何落地

- **身份关联只凭依据**：仅 `relation` / `alias_of` / `same_as` / `aliases` 等边会合并
  身份；被引用但从未被网关观察到的 id 不会被当成真实会话。疑似别名却无关联依据时
  （例如同观察点出现一个对不上的新 id），不猜测并单，打 `alias_without_basis` 交调查。
- **回执核查四要素**：① 身份存在且落在单内、别名有关联依据；② 委托一致；
  ③ `confirmed_on` 命中该会话关联组的观察点（或有明确结束状态观察）；④ 时间信息
  （迟到不阻断，只标记 `late`；回报早于处理单会标问题）。
- **旧证据不结新单**：只有 `for` 显式指向本单且核查通过的回执才能结本单；旧单的回执、
  从旧计划重复出现的观察都不会自动结掉一张新单，新单保持未决并产生追查项；只有针对
  新单的、核查通过的新回报才能结新单。
- **未决与责任**：未完成核查的回执生成 `unverified_receipt`，未收完的单内会话生成
  `unconfirmed_stop`；责任人优先取处理单 `owner/assignee`，否则按委托范围落到
  `handler:<scope>`，无法定位委托时为 `investigation-desk`。
- **经办可见性**：`Actor(scopes=..., contracts=..., sites=..., devices=..., sessions=...,
  items=...)` 取并集授权；`filter_sources` 返回同构的三份来源子集，可再次交给
  `analyze`。county-a 经办只见 contract-A/revoke-A、sess-A/sess-A-peer、stop-1/end-right，
  看不到 contract-B、sess-B、draft-b 等“其它行动”；越权直取由 `ensure_can_see` 抛
  `NotAuthorized`。
- **核准范围**：`Service.approve_plan` 只核准“目标委托已撤权/到期或已有在册收口单”的
  计划；对仍 active 且未受影响的合法任务默认抛 `ScopeViolation`，拒绝事件也写审计。
  显式 `override=True` 且给 `reason` 才可强制核准并留痕。
- **迟到回报可追溯**：`trace_receipt(id)` 一次取回当时的委托（含行为时/接收时的规定
  状态）、会话与关联依据、处理单、回执核查、相关观察和时间（含 `late`）。
- **可办理 / 可交接**：`Service` 支持登记委托、撤权、观察、下收口单、提计划、核准、
  回传回执、分派、委托交接（`handover_commission`），全部追加审计；`save(dir)` /
  `Service.load(dir)` 在同构资料目录做 JSON 往返。

## Python API 速览

规范实现都在 `service.py`，返回值均为 JSON 可序列化的普通 `dict/list`：

```python
from pathlib import Path
from service import analyze, Actor, Service, trace_receipt, duty_board

report = analyze(Path("records"))                 # 也可传 sources 字典 / None
report["authority"]        # 规定状态
report["sessions"]         # 观测状态（别名关联 + 是否收口）
report["orders"]           # 处理单核查状态与 diff
report["receipts"]         # 全部回执核查（含无主/找不到单）
report["plans"]            # 计划是否在范围、是否受保护、可否核准
report["investigations"]   # 未决/调查与责任
report["findings"]         # 状态滞后、缺核准记录、受保护任务等发现
report["duty"]              # 值班三查聚合

han_a = Actor.handler("zhang", county="county-a")
scoped = analyze(Path("records"), actor=han_a)    # 经办受限视角

trace = trace_receipt(Path("records"), "end-right")

svc = Service.load(Path("records"))
svc.issue_stop_order("contract-A", ["alpha-q"], at=70)
svc.record_receipt("<order-id>", "peer-11", at=71, received=72, confirmed_on="outer")
svc.approve_plan("stop-1", by=Actor.security_lead())   # 超范围草稿会抛 ScopeViolation
svc.save(Path("out-records"))
```

`service.py` 之外，仓库还提供 `disposition.py`、`reconcile.py`、`review.py`、
`admin.py`、`workflow.py`、`authority.py`、`sessions.py`、`duty.py`、`closure.py`、
`commission.py`、`revocation.py`、`case_service.py`、`dispositions.py` 等**薄兼容入口**，
它们只是把 `service` 的公共名字原样转出；规范实现与测试以 `service.py` 为准。

## HTTP/JSON 联调（可选）

```sh
python3 server.py --host 127.0.0.1 --port 8765
```

- `GET /api/analyze?scope=county-a&as_of=58`
- `GET /api/duty`
- `GET /api/trace/end-right`
- `GET /api/sources/authority?offset=0&limit=2`
- `POST /api/command`，body 如
  `{"action":"record_receipt","kwargs":{"order_id":"stop-1","seen_id":"peer-11","confirmed_on":"outer"}}`

写操作仅开放白名单命令，且只改内存中的 `Service`，不回写 `records/`，便于反复联调。

## 测试

`test_records_view.py` 是资料读取与分页的原始测试；`test_zz_local_acceptance.py`
以种子资料和测试内构造的对抗样本覆盖上述全部规则（未知身份、无依据别名、站点不符、
旧证据不结新单、部分收口、到期/撤权、经办可见性、核准范围、交接、存取往返与 CLI）。

```sh
python3 -m unittest -v
```
