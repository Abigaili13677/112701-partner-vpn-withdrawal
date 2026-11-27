"""委托撤回与存量会话处置服务（离线、纯标准库）。

设计原则
--------
* 三份独立来源 ``authority`` / ``observations`` / ``dispositions`` 都是只追加的
  合成事实，本模块不会把“撤权登记”当成“实际断开”。
* 会话身份只凭观察记录里的关联字段（``relation`` 等）合并；没有关联依据的别名
  不会被猜测到同一会话，无法确认的事项进入调查队列。
* 处理单的收口必须同时满足：回执显式指向该单、``seen_id`` 能凭关联依据落到单内
  会话、``confirmed_on`` 与该会话观察到的网关位置一致。旧单的回执/重复观察绝不
  会自动结掉新单。
* 规定状态（权限部门）、观测状态（网关事实）、同意后的处置差异（对账）分开给出。
* 经办通过 :class:`Actor` 限定可见的委托、会话、处理单与其它行动。

``analyze`` / ``build_report`` 返回完全 JSON 可序列化的报告，便于 CLI、测试或
  上层服务直接消费。
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable

from records_view import load_sources

DEFAULT_RECORDS = Path(__file__).with_name("records")

AUTHORITY = "authority"
OBSERVATIONS = "observations"
DISPOSITIONS = "dispositions"
CANONICAL_SOURCES = (AUTHORITY, OBSERVATIONS, DISPOSITIONS)

# 观察记录里可作为“同一身份关联依据”的字段。
RELATION_FIELDS = (
    "relation",
    "relation_to",
    "related_to",
    "alias_of",
    "same_as",
    "same_session",
    "correlates_to",
    "linked_to",
    "parent",
)
ALIAS_LIST_FIELDS = ("aliases", "also_seen_as", "observed_aliases")

# 明确表示会话已经结束的观察状态。
END_STATUSES = {
    "ended",
    "end",
    "closed",
    "close",
    "done",
    "disconnected",
    "stopped",
    "stop",
    "terminated",
    "finished",
    "revoked_close",
}
SEEN_STATUSES = {"seen", "active", "open", "connected", "alive", "present"}

ORDER_TYPE_WORDS = {"order", "stop", "stop_order", "ticket", "handling", "处理单", "工单"}
RECEIPT_TYPE_WORDS = {
    "receipt",
    "report",
    "callback",
    "end",
    "end_report",
    "stop_report",
    "回执",
    "回报",
}
PLAN_TYPE_WORDS = {"plan", "draft", "closure_plan", "收口计划", "计划"}
APPROVAL_TYPE_WORDS = {"approval", "decision", "approve", "核准", "审批"}

EVENT_TIME_FIELDS = (
    "at",
    "received",
    "effective",
    "started",
    "time",
    "ts",
    "timestamp",
    "issued_at",
    "decided_at",
    "observed_at",
    "reported_at",
)


# --------------------------------------------------------------------------- #
# 错误类型
# --------------------------------------------------------------------------- #
class ServiceError(Exception):
    """所有服务层错误的基类。"""


class ValidationError(ServiceError, ValueError):
    """登记内容不合法。"""


class NotFound(ServiceError, KeyError):
    """指定的委托/会话/处理单/回执不存在或对当前经办不可见。"""


class NotAuthorized(ServiceError, PermissionError):
    """经办无权查看或办理该对象。"""


class ScopeViolation(ServiceError):
    """收口计划超出委托范围，或会影响未受影响的合法任务。"""


class ConflictError(ServiceError):
    """状态冲突，例如重复核准或标识冲突。"""


# 兼容性别名：部分调用方可能使用这些命名。
OutOfScope = ScopeViolation
PermissionDenied = NotAuthorized


# --------------------------------------------------------------------------- #
# 经办 / 可见范围
# --------------------------------------------------------------------------- #
class Actor:
    """办理人及其可见/可核对范围。

    所有过滤条件取并集；任一条件命中即可见。不传任何范围且未显式限制时为
    全量视角（用于值班/安全负责人的离线总览）。经办场景应至少提供 ``scopes``
    或 ``contracts`` / ``sites``。

    参数
    ----
    name: 经办标识。
    role: 角色（``handler`` / ``security_lead`` / ``duty`` / ``admin`` /
        ``investigator``）。角色本身不绕过委托范围校验。
    scopes / counties: 可核对的委托方/地域/安全区，例如 ``county-a``。
    contracts: 可核对的委托 id。
    sites: 可核对的网关观察点，例如 ``outer``。
    devices: 可核对的承包设备身份。
    sessions: 显式指定可核对的会话标识（观察 id 或其关联别名）。
    items: 显式指定可见的处理单/回执/计划 id（例如派单）。
    all_access: 显式全量视角。
    """

    def __init__(
        self,
        name: str | None = None,
        role: str = "handler",
        scopes: Iterable[str] | None = None,
        counties: Iterable[str] | None = None,
        contracts: Iterable[str] | None = None,
        sites: Iterable[str] | None = None,
        devices: Iterable[str] | None = None,
        sessions: Iterable[str] | None = None,
        items: Iterable[str] | None = None,
        assignee: str | None = None,
        all_access: bool = False,
        **aliases: Any,
    ) -> None:
        # 宽容接受常见单数/近义参数：county/scope/contract/site/... 。
        singular_map = {
            "county": "counties", "scope": "scopes", "zone": "scopes",
            "contract": "contracts", "site": "sites", "device": "devices",
            "session": "sessions", "item": "items",
        }
        extra_sets: dict[str, list[Any]] = {}
        for key, value in list(aliases.items()):
            if key in singular_map:
                extra_sets.setdefault(singular_map[key], []).extend(_as_list(value))
                aliases.pop(key)
        if aliases:
            raise TypeError(f"Actor 收到未知参数: {sorted(aliases)}")

        self.name = name
        self.role = role
        self.scopes = set(_as_list(scopes)) | set(_as_list(counties)) | set(extra_sets.get("scopes", [])) | set(extra_sets.get("counties", []))
        self.contracts = set(_as_list(contracts)) | set(extra_sets.get("contracts", []))
        self.sites = set(_as_list(sites)) | set(extra_sets.get("sites", []))
        self.devices = set(_as_list(devices)) | set(extra_sets.get("devices", []))
        self.sessions = set(_as_list(sessions)) | set(extra_sets.get("sessions", []))
        self.items = set(_as_list(items)) | set(extra_sets.get("items", []))
        self.assignee = assignee or name
        # 没有给出任何约束时，默认视为全量，方便离线总览；一旦给了约束就严格过滤。
        self.unrestricted = bool(all_access) or not (
            self.scopes
            or self.contracts
            or self.sites
            or self.devices
            or self.sessions
            or self.items
        )

    # 便捷构造 ------------------------------------------------------------- #
    @classmethod
    def handler(
        cls,
        name: str | None = None,
        county: str | None = None,
        *,
        scopes: Iterable[str] | None = None,
        contracts: Iterable[str] | None = None,
        sites: Iterable[str] | None = None,
        **kw: Any,
    ) -> "Actor":
        scope_set = list(_as_list(scopes))
        if county:
            scope_set.append(county)
        return cls(
            name=name or (f"handler:{county}" if county else "handler"),
            role="handler",
            scopes=scope_set or None,
            contracts=contracts,
            sites=sites,
            **kw,
        )

    @classmethod
    def duty(cls, name: str = "duty", **kw: Any) -> "Actor":
        return cls(name=name, role="duty", all_access=not kw, **kw)

    @classmethod
    def security_lead(cls, name: str = "security-lead", **kw: Any) -> "Actor":
        return cls(name=name, role="security_lead", all_access=not kw, **kw)

    def describe(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "role": self.role,
            "unrestricted": self.unrestricted,
            "scopes": sorted(self.scopes),
            "contracts": sorted(self.contracts),
            "sites": sorted(self.sites),
            "devices": sorted(self.devices),
            "sessions": sorted(self.sessions),
            "items": sorted(self.items),
        }


# 命名兼容：部分调用方可能称其为 Principal / User / Viewer。
Principal = Actor
User = Actor
Viewer = Actor


def coerce_actor(actor: Any, viewer: Any = None) -> Actor | None:
    target = actor if actor is not None else viewer
    if target is None or isinstance(target, Actor):
        return target
    if isinstance(target, str):
        return Actor(name=target, scopes=[target])
    if isinstance(target, dict):
        import inspect

        params = set(inspect.signature(Actor.__init__).parameters) - {"self"}
        singular = {"county", "scope", "zone", "contract", "site",
                    "device", "session", "item"}
        allowed = params | singular
        return Actor(**{k: v for k, v in target.items() if k in allowed})
    raise ValidationError(f"无法识别的经办对象: {target!r}")


# --------------------------------------------------------------------------- #
# 基础工具
# --------------------------------------------------------------------------- #
def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, (list, tuple, set, frozenset)):
        return list(value)
    return [value]


def tkey(value: Any) -> Any:
    """把时间字段转成可比较的标量；无法解析返回 ``None``。

    合成资料使用整数逻辑时钟；同时宽容支持数字字符串与 ISO-8601。
    """
    if value is None or isinstance(value, bool):
        return None if value is None else int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        try:
            number = float(text)
            return int(number) if number.is_integer() else number
        except ValueError:
            pass
        try:
            from datetime import datetime

            iso = text.replace("Z", "+00:00")
            dt = datetime.fromisoformat(iso)
            return dt.timestamp()
        except ValueError:
            return None
    return None


def _time_reached(as_of: Any, moment: Any) -> bool:
    a, m = tkey(as_of), tkey(moment)
    if a is None or m is None:
        return False
    return a >= m


def as_sources(source: Any = None) -> dict[str, list[dict[str, Any]]]:
    """把目录 / ``sources`` 字典 / ``Service`` 统一成三份来源的可变拷贝。"""
    if source is None:
        data = load_sources(DEFAULT_RECORDS)
    elif isinstance(source, Service):
        data = source.sources
    elif isinstance(source, (str, Path)):
        data = load_sources(Path(source))
    elif isinstance(source, list):
        data = _bucket_rows(source)
    elif isinstance(source, dict):
        data = source
    else:
        raise ValidationError(f"无法识别的资料来源: {type(source).__name__}")

    result: dict[str, list[dict[str, Any]]] = {}
    for key in CANONICAL_SOURCES:
        if key in data and not isinstance(data[key], list):
            raise ValidationError(f"来源 {key!r} 必须是对象数组")
    for key, rows in data.items():
        if not isinstance(rows, list):
            # 非列表的附加信息（例如已经生成的报告片段）不作为来源记录。
            continue
        result[str(key)] = [dict(row) for row in rows if isinstance(row, dict)]
    # 保证三个标准键存在，便于调用方。
    for key in CANONICAL_SOURCES:
        result.setdefault(key, [])
    return result


def _bucket_rows(rows: list[Any]) -> dict[str, list[dict[str, Any]]]:
    """把裸记录列表按形状宽容地归入三份来源，便于只传一份记录的调用方式。"""
    buckets: dict[str, list[dict[str, Any]]] = {key: [] for key in CANONICAL_SOURCES}
    for row in rows:
        if not isinstance(row, dict):
            continue
        kind = _row_kind(row)
        if kind in ("contract", "revocation"):
            buckets[AUTHORITY].append(row)
        elif kind in ("order", "receipt", "plan", "approval"):
            buckets[DISPOSITIONS].append(row)
        elif kind == "observation" or "observed_id" in row:
            buckets[OBSERVATIONS].append(row)
        elif "sessions" in row or "seen_id" in row or "candidate" in row or "approved" in row or "for" in row:
            buckets[DISPOSITIONS].append(row)
        elif "effective" in row or "expires" in row or "scope" in row or "device" in row or "firm" in row:
            buckets[AUTHORITY].append(row)
        else:
            buckets[OBSERVATIONS].append(row)
    return buckets


def horizon(sources: dict[str, Any] | Any) -> Any:
    """资料中“事实类”时间字段的最大值（不含 expires 这类截止期限）。"""
    sources = as_sources(sources) if not isinstance(sources, dict) else sources
    latest: Any = None
    for rows in sources.values():
        if not isinstance(rows, list):
            continue
        for row in rows:
            if not isinstance(row, dict):
                continue
            for field in EVENT_TIME_FIELDS:
                key = tkey(row.get(field))
                if key is None:
                    continue
                if latest is None or key > latest:
                    latest = key
    if isinstance(latest, float) and latest.is_integer():
        return int(latest)
    return latest


def _row_kind(row: dict[str, Any]) -> str:
    explicit = str(row.get("type") or row.get("kind") or "").strip().lower()
    if explicit:
        if explicit in ORDER_TYPE_WORDS or "order" in explicit or "ticket" in explicit:
            return "order"
        if explicit in RECEIPT_TYPE_WORDS or "receipt" in explicit or "report" in explicit:
            return "receipt"
        if explicit in PLAN_TYPE_WORDS or "plan" in explicit or "draft" in explicit:
            return "plan"
        if explicit in APPROVAL_TYPE_WORDS or "approv" in explicit or "decision" in explicit:
            return "approval"
        if "revoc" in explicit:
            return "revocation"
        if "contract" in explicit or "commission" in explicit or "mandate" in explicit:
            return "contract"
        if "observ" in explicit or "session" in explicit or "gateway" in explicit:
            return "observation"

    # 结构化兜底判定（顺序重要：approval/receipt 都可能带 for）。
    if ("effective" in row and "contract" in row) or str(row.get("revoke", "")).lower() == "true":
        return "revocation"
    if ("expires" in row or "scope" in row or "firm" in row) and "sessions" not in row:
        return "contract"
    if ("approved" in row or "decision" in row or "approver" in row or "approved_by" in row) and (
        "for" in row or "target" in row or "plan" in row or "order" in row
    ) and "seen_id" not in row:
        return "approval"
    if "for" in row and ("seen_id" in row or "received" in row or "confirmed_on" in row or "result" in row):
        return "receipt"
    if "sessions" in row and isinstance(row.get("sessions"), list):
        return "order"
    if "candidate" in row or "target" in row or ("approved" in row and "sessions" not in row):
        return "plan"
    if "seen_id" in row:
        return "receipt"
    return "unknown"


# --------------------------------------------------------------------------- #
# 身份关联（会话别名）
# --------------------------------------------------------------------------- #
class _DSU:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def add(self, x: str) -> None:
        if x not in self.parent:
            self.parent[x] = x

    def find(self, x: str) -> str:
        self.add(x)
        root = x
        while self.parent[root] != root:
            root = self.parent[root]
        while self.parent[x] != x:
            nxt = self.parent[x]
            self.parent[x] = root
            x = nxt
        return root

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            # 不在这里决定代表元，统一由评分挑选 canonical。
            self.parent[rb] = ra


def _all_referenced_tokens(sources: dict[str, list[dict[str, Any]]]) -> set[str]:
    tokens: set[str] = set()
    for row in sources.get(OBSERVATIONS, []):
        for key in ("observed_id", "id", *RELATION_FIELDS):
            value = row.get(key)
            if isinstance(value, str) and value:
                tokens.add(value)
        for key in ALIAS_LIST_FIELDS:
            for value in _as_list(row.get(key)):
                if isinstance(value, str):
                    tokens.add(value)
    for row in sources.get(DISPOSITIONS, []):
        for key in ("seen_id", "candidate", "target", "for", "order", "order_id", "plan"):
            value = row.get(key)
            if isinstance(value, str) and value:
                tokens.add(value)
        for value in _as_list(row.get("sessions")):
            if isinstance(value, str):
                tokens.add(value)
    return tokens


def build_graph(sources: dict[str, Any]) -> dict[str, Any]:
    """构建会话别名关联图。

    返回内部索引（含 set，不直接 JSON 序列化）。公开的 JSON 友好版本见
    :func:`resolve_sessions`。
    """
    sources = as_sources(sources)
    dsu = _DSU()
    record_id_to_token: dict[str, str] = {}
    edges: list[dict[str, str]] = []

    for token in _all_referenced_tokens(sources):
        dsu.add(token)

    observations = sources.get(OBSERVATIONS, [])
    for row in observations:
        token = row.get("observed_id")
        rid = row.get("id")
        if not isinstance(token, str) or not token:
            continue
        dsu.add(token)
        if isinstance(rid, str):
            record_id_to_token[rid] = token
        targets: list[str] = []
        for field in RELATION_FIELDS:
            value = row.get(field)
            if isinstance(value, str) and value:
                targets.append(value)
        for field in ALIAS_LIST_FIELDS:
            for value in _as_list(row.get(field)):
                if isinstance(value, str) and value:
                    targets.append(value)
        for target in targets:
            dsu.add(target)
            dsu.union(token, target)
            edges.append({"from": token, "to": target, "basis": str(rid), "field": _field_used(row, target)})

    # 收集每个分量的信息。
    members_by_root: dict[str, set[str]] = {}
    for node in list(dsu.parent):
        root = dsu.find(node)
        members_by_root.setdefault(root, set()).add(node)

    groups: dict[str, dict[str, Any]] = {}
    canonical_of: dict[str, str] = {}

    for _root, members in members_by_root.items():
        member_obs = [r for r in observations if r.get("observed_id") in members]
        site_tokens = {r.get("observed_id") for r in member_obs if r.get("site")}
        relation_targets = {e["to"] for e in edges}

        def score(token: str) -> tuple[int, int, int]:
            has_site = 10 if token in site_tokens else 0
            targeted = 3 if token in relation_targets else 0
            direct_contract = 1 if any(
                r.get("observed_id") == token and r.get("contract") for r in member_obs
            ) else 0
            return has_site + targeted + direct_contract, has_site, targeted

        # 分数最高者作为 canonical；同分时取字典序最小，保证确定性。
        canonical = min(members, key=lambda t: (-score(t)[0], t))

        basis = sorted({e["basis"] for e in edges if e["from"] in members or e["to"] in members})
        relation_pairs = [
            e for e in edges if e["from"] in members and e["to"] in members
        ]
        sites = sorted({str(r["site"]) for r in member_obs if r.get("site")})
        contracts = sorted({str(r["contract"]) for r in member_obs if r.get("contract")})
        record_ids = sorted({str(r["id"]) for r in member_obs if r.get("id") is not None})
        started_values = [tkey(r.get("started")) for r in member_obs]
        started_values = [v for v in started_values if isinstance(v, (int, float))]
        statuses = {str(r.get("status")).lower() for r in member_obs if r.get("status")}
        has_end_status = bool(statuses & END_STATUSES)
        aliases = sorted(m for m in members if m != canonical)

        group = {
            "canonical": canonical,
            "members": members,
            "aliases": set(aliases),
            "basis": basis,
            "relations": relation_pairs,
            "sites": set(sites),
            "contracts": set(contracts),
            "observation_ids": set(record_ids),
            "started": min(started_values) if started_values else None,
            "statuses": statuses,
            "has_end_status": has_end_status,
            "observed": bool(member_obs),
        }
        groups[canonical] = group
        for member in members:
            canonical_of[member] = canonical

    return {
        "canonical_of": canonical_of,
        "groups": groups,
        "edges": edges,
        "record_id_to_token": record_id_to_token,
    }


def _field_used(row: dict[str, Any], target: str) -> str:
    for field in RELATION_FIELDS + ALIAS_LIST_FIELDS:
        value = row.get(field)
        if isinstance(value, str) and value == target:
            return field
        if field in ALIAS_LIST_FIELDS and target in _as_list(value):
            return field
    return "relation"


def resolve_token(token: Any, graph: dict[str, Any]) -> str | None:
    """把观察 id / 记录 id / 别名解析为 canonical 会话 id。"""
    if not isinstance(token, str) or not token:
        return None
    rid_map = graph["record_id_to_token"]
    if token in rid_map:
        token = rid_map[token]
    return graph["canonical_of"].get(token)


def resolve_sessions(source: Any, *, observed_only: bool = True) -> dict[str, dict[str, Any]]:
    """JSON 友好的会话关联结果，按 canonical id 索引。

    默认只返回至少有一条网关观察记录的真实身份分组；被引用但从未在观察来源
    出现的标识（未知 seen_id、处理单 id 等）不作为会话列出，仍可通过
    :func:`build_graph` / :func:`identity_index` 解析。
    """
    sources = as_sources(source)
    graph = build_graph(sources)
    result: dict[str, dict[str, Any]] = {}
    for canonical, group in graph["groups"].items():
        if observed_only and not group["observed"]:
            continue
        result[canonical] = {
            "canonical_id": canonical,
            "observed_id": canonical,
            "members": sorted(group["members"]),
            "aliases": sorted(group["aliases"]),
            "correlation_basis": group["basis"],
            "relations": group["relations"],
            "sites": sorted(group["sites"]),
            "contracts": sorted(group["contracts"]),
            "contract": sorted(group["contracts"])[0] if len(group["contracts"]) == 1
            else (sorted(group["contracts"])[0] if group["contracts"] else None),
            "contract_conflict": len(group["contracts"]) > 1,
            "observation_ids": sorted(group["observation_ids"]),
            "started": group["started"],
            "statuses": sorted(group["statuses"]),
            "has_end_status": group["has_end_status"],
            "observed": group["observed"],
        }
    return result


def correlate_observations(source: Any) -> dict[str, dict[str, Any]]:
    return resolve_sessions(source)


def build_session_graph(source: Any) -> dict[str, dict[str, Any]]:
    return resolve_sessions(source)


def identity_index(source: Any) -> dict[str, str]:
    """把每个 observed_id、观察记录 id 与别名映射到 canonical 会话。"""
    sources = as_sources(source)
    graph = build_graph(sources)
    index: dict[str, str] = {}
    for token, canonical in graph["canonical_of"].items():
        resolved = resolve_token(token, graph)
        index[token] = resolved or canonical
    for record_id, token in graph["record_id_to_token"].items():
        resolved = resolve_token(record_id, graph)
        if resolved:
            index[record_id] = resolved
            index[token] = resolved
    return index


# --------------------------------------------------------------------------- #
# 规定状态：委托与撤权
# --------------------------------------------------------------------------- #
def _authority_rows(sources: dict[str, list[dict[str, Any]]]) -> tuple[list[dict], list[dict]]:
    contracts: list[dict] = []
    revocations: list[dict] = []
    for row in sources.get(AUTHORITY, []):
        kind = _row_kind(row)
        if kind == "revocation":
            revocations.append(row)
        elif kind == "contract":
            contracts.append(row)
        else:
            # 无法明确分类但带 contract/effective 的按撤权，否则尝试按委托。
            if row.get("contract") and row.get("effective") is not None:
                revocations.append(row)
            else:
                contracts.append(row)
    return contracts, revocations


def authority_status(source: Any, now: Any = None, **kw: Any) -> dict[str, dict[str, Any]]:
    """返回每个委托在 ``now``（默认资料时间地平线）的规定状态。"""
    sources = as_sources(source)
    as_of = now if now is not None else kw.get("as_of")
    if as_of is None:
        as_of = horizon(sources)
    contracts, revocations = _authority_rows(sources)

    rev_by_contract: dict[str, list[dict]] = {}
    for rev in revocations:
        cid = rev.get("contract") or rev.get("target") or rev.get("for")
        if isinstance(cid, str):
            rev_by_contract.setdefault(cid, []).append(rev)

    device_index: dict[str, list[str]] = {}
    account_index: dict[str, list[str]] = {}
    for contract in contracts:
        cid_ = str(contract.get("id"))
        device = contract.get("device")
        if isinstance(device, str):
            device_index.setdefault(device, []).append(cid_)
        account = _contract_account(contract)
        if isinstance(account, str):
            account_index.setdefault(account, []).append(cid_)

    result: dict[str, dict[str, Any]] = {}
    for contract in contracts:
        cid = str(contract.get("id"))
        revs = rev_by_contract.get(cid, [])
        effective_times = [tkey(r.get("effective")) for r in revs]
        effective_times = [t for t in effective_times if isinstance(t, (int, float))]
        revoked_at = min(effective_times) if effective_times else None
        revoked = revoked_at is not None and (
            as_of is None or (isinstance(as_of, (int, float)) and as_of >= revoked_at)
            or _time_reached(as_of, revoked_at)
        )
        expires_key = tkey(contract.get("expires"))
        expired = expires_key is not None and (
            as_of is not None and _time_reached(as_of, contract.get("expires"))
        )

        def _is_handover(rev: dict[str, Any]) -> bool:
            text = f"{rev.get('reason', '')} {rev.get('kind', '')} {rev.get('nature', '')}".lower()
            return "handover" in text or "hand_over" in text or "交接" in text

        non_handover_ends = [r for r in revs if not _is_handover(r)]
        handover_to = next((r.get("successor") for r in revs if _is_handover(r)), None)

        if revoked and non_handover_ends:
            status = "revoked"
        elif revoked:
            status = "handed_over"
        elif expired:
            status = "expired"
        elif as_of is None:
            status = "unknown_time"
        else:
            status = "active"

        scope = contract.get("scope")
        zones = list(contract.get("zones") or contract.get("allowed_zones") or [])
        if isinstance(scope, str) and scope not in zones:
            zones.insert(0, scope)

        device = contract.get("device")
        account = _contract_account(contract)
        parallel: set[str] = set()
        if device:
            parallel.update(c for c in device_index.get(device, []) if c != cid)
        if account:
            parallel.update(c for c in account_index.get(account, []) if c != cid)

        permitted = status == "active"
        result[cid] = {
            "id": cid,
            "record": contract,
            "firm": contract.get("firm"),
            "principal": contract.get("principal") or contract.get("client") or scope,
            "scope": scope,
            "allowed_zones": zones,
            "device": device,
            "account": account,
            "expires": contract.get("expires"),
            "revocations": [r.get("id") for r in revs if r.get("id") is not None],
            "revoked_at": revoked_at,
            "revoked": revoked,
            "expired": expired,
            "status": status,
            "state": status,
            "prescribed_status": status,
            "permitted": permitted,
            "may_continue": permitted,
            "can_continue": permitted,
            "parallel_mandates": sorted(parallel),
            "scope_extension_from_parallel_forbidden": bool(parallel),
            "handed_over_to": handover_to,
        }
    return result


def _contract_account(contract: dict[str, Any]) -> str | None:
    account = (
        contract.get("account")
        or contract.get("username")
        or contract.get("contractor_account")
        or contract.get("login")
    )
    return account if isinstance(account, str) and account else None


def prescribed_status(source: Any, now: Any = None, **kw: Any) -> dict[str, dict[str, Any]]:
    return authority_status(source, now=now, **kw)


def is_permitted(source: Any, contract_id: str, now: Any = None) -> bool:
    statuses = authority_status(source, now)
    if contract_id not in statuses:
        raise NotFound(f"没有该委托: {contract_id}")
    return bool(statuses[contract_id]["permitted"])


def can_continue(source: Any, contract_id: str, now: Any = None) -> bool:
    return is_permitted(source, contract_id, now)


def can_reach(source: Any, contract_id: str, zone: str | None, now: Any = None) -> bool:
    """该委托在 ``now`` 是否仍在时限内且被允许到达 ``zone`` 安全区。"""
    statuses = authority_status(source, now)
    av = statuses.get(contract_id)
    if av is None:
        raise NotFound(f"没有该委托: {contract_id}")
    if not av["permitted"]:
        return False
    if zone is None:
        return True
    return zone in set(av.get("allowed_zones") or []) or av.get("scope") == zone


def device_can_reach(source: Any, device: str, zone: str | None, now: Any = None) -> str | None:
    """返回同一承包设备到达某安全区所依据的具体委托；不会合并多委托范围。

    若没有任何“仍有效且范围包含该安全区”的委托，返回 ``None``。即使该设备在
    另一县仍有未到期委托，也不能用它覆盖已撤权委托对应的安全区。
    """
    for cid, av in authority_status(source, now).items():
        if av.get("device") != device or not av["permitted"]:
            continue
        if zone is None or zone in set(av.get("allowed_zones") or []):
            return cid
    return None


def account_can_reach(source: Any, account: str, zone: str | None, now: Any = None) -> str | None:
    """与 :func:`device_can_reach` 相同，但按承包账号身份判定，同样不合并委托范围。"""
    for cid, av in authority_status(source, now).items():
        if av.get("account") != account or not av["permitted"]:
            continue
        if zone is None or zone in set(av.get("allowed_zones") or []):
            return cid
    return None


# --------------------------------------------------------------------------- #
# 回执核查与处理单对账
# --------------------------------------------------------------------------- #
def _disposition_parts(
    sources: dict[str, list[dict[str, Any]]]
) -> tuple[list[dict], list[dict], list[dict], list[dict]]:
    orders: list[dict] = []
    receipts: list[dict] = []
    plans: list[dict] = []
    approvals: list[dict] = []
    for row in sources.get(DISPOSITIONS, []):
        kind = _row_kind(row)
        if kind == "order":
            orders.append(row)
        elif kind == "receipt":
            receipts.append(row)
        elif kind == "plan":
            plans.append(row)
        elif kind == "approval":
            approvals.append(row)
        else:
            # 兜底：有 for/seen_id 视为回执，有 sessions 视为处理单，其余视为计划草稿。
            if row.get("seen_id") or (row.get("for") and "approved" not in row):
                receipts.append(row)
            elif isinstance(row.get("sessions"), list):
                orders.append(row)
            else:
                plans.append(row)
    return orders, receipts, plans, approvals


def _approval_map(approvals: list[dict]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    for row in approvals:
        target = row.get("target") or row.get("for") or row.get("plan") or row.get("order")
        if not isinstance(target, str):
            continue
        decision = row.get("approved", row.get("decision"))
        if isinstance(decision, str):
            approved = decision.strip().lower() in {"approved", "allow", "yes", "true", "同意", "核准"}
        else:
            approved = bool(decision) if decision is not None else bool(row.get("by") or row.get("approver"))
        result[target] = {
            "approved": approved,
            "by": row.get("by") or row.get("approver") or row.get("approved_by"),
            "at": row.get("at") or row.get("decided_at"),
            "record_id": row.get("id"),
        }
    return result


def verify_receipt(
    receipt: dict[str, Any],
    order: dict[str, Any] | None,
    graph: dict[str, Any],
    sessions_view: dict[str, dict[str, Any]],
) -> dict[str, Any]:
    """核查单条停止回报是否足以证明对应处理单已收口。"""
    rid = receipt.get("id")
    seen = receipt.get("seen_id") or receipt.get("observed_id") or receipt.get("session")
    remapped = graph["record_id_to_token"].get(seen, seen) if isinstance(seen, str) else seen
    canonical = resolve_token(seen, graph)
    group = sessions_view.get(canonical) if canonical else None

    checks: list[dict[str, Any]] = []
    observed_tokens = set(graph["record_id_to_token"].values())
    seen_is_observed = remapped in observed_tokens or (group is not None and group.get("observed"))

    # 1) 身份与处理单范围。别名只有凭 relation 等边并入同组才认可。
    alias_basis: list[str] = list(group["correlation_basis"]) if group else []
    identity_ok = canonical is not None and group is not None and bool(group.get("observed"))
    identity_code = "ok"

    if order is None:
        identity_ok = False
        identity_code = "receipt_without_order"
        in_order = False
        via_alias = False
    else:
        raw_sessions = list(_as_list(order.get("sessions")))
        order_canons = {resolve_token(s, graph) for s in raw_sessions}
        order_canons.discard(None)
        direct = seen in raw_sessions or remapped in raw_sessions
        in_order = canonical in order_canons
        via_alias = bool(in_order and not direct)
        relation_ok = bool(alias_basis) if via_alias else True

        if canonical is None:
            identity_code = "identity_unresolved"
        elif not in_order:
            identity_code = "seen_not_in_order"
        elif via_alias and not relation_ok:
            identity_code = "alias_without_basis"
        elif group is None or not group.get("observed") or not seen_is_observed:
            identity_code = "seen_id_not_observed"
        else:
            identity_code = "ok"
        identity_ok = identity_code == "ok"

    checks.append({
        "check": "identity_and_order_scope",
        "ok": identity_ok,
        "code": identity_code,
        "seen_id": seen,
        "canonical_session": canonical,
        "in_order": in_order if order is not None else False,
        "via_alias": via_alias if order is not None else False,
        "correlation_basis": alias_basis,
        # 同义码，便于不同调用方按“别名无法确认/身份待查”识别。
        "aliases": _identity_alias_codes(identity_code),
    })

    if not seen_is_observed:
        checks.append({
            "check": "gateway_seen_id_exists",
            "ok": False,
            "code": "seen_id_not_observed",
            "aliases": ["unknown_gateway_identity", "unconfirmed_identity"],
            "seen_id": seen,
        })
        identity_ok = False
    else:
        checks.append({"check": "gateway_seen_id_exists", "ok": True, "code": "ok", "seen_id": seen})

    # 2) 委托/合同一致。
    contract_ok = True
    contract_code = "ok"
    if order is not None and group is not None:
        order_contract = order.get("contract")
        group_contracts = set(group["contracts"])
        if group.get("contract_conflict"):
            contract_ok = False
            contract_code = "contract_conflict_in_observations"
        elif order_contract and group_contracts and order_contract not in group_contracts:
            contract_ok = False
            contract_code = "contract_mismatch"
    checks.append({
        "check": "contract_consistency",
        "ok": contract_ok,
        "code": contract_code,
        "order_contract": order.get("contract") if order else None,
        "observed_contracts": group["contracts"] if group else [],
    })

    # 3) 网关位置佐证，或明确的结束状态观察。
    confirmed_on = receipt.get("confirmed_on") or receipt.get("site") or receipt.get("confirm_site")
    site_ok = False
    site_code = "no_gateway_confirmation"
    if group is not None:
        if confirmed_on is not None and confirmed_on in group["sites"]:
            site_ok = True
            site_code = "confirmed_on_site"
        elif group["has_end_status"]:
            site_ok = True
            site_code = "end_status_observed"
        elif confirmed_on is not None and group["sites"]:
            site_code = "confirmation_site_unmatched"
        elif confirmed_on is not None:
            site_code = "confirmation_site_has_no_observation"
    checks.append({
        "check": "gateway_confirmation",
        "ok": site_ok,
        "code": site_code,
        "confirmed_on": confirmed_on,
        "observed_sites": group["sites"] if group else [],
    })

    # 4) 时间信息（迟到回报不阻断，只标记）。
    late = False
    if receipt.get("received") is not None and receipt.get("at") is not None:
        late = _time_reached(receipt.get("received"), receipt.get("at")) and tkey(
            receipt.get("received")
        ) != tkey(receipt.get("at"))
    before_order = False
    if order is not None and receipt.get("at") is not None and order.get("at") is not None:
        ra, oa = tkey(receipt.get("at")), tkey(order.get("at"))
        if isinstance(ra, (int, float)) and isinstance(oa, (int, float)) and ra < oa:
            before_order = True
    checks.append({
        "check": "timing",
        "ok": not before_order,
        "code": "receipt_before_order" if before_order else "ok",
        "late_arrival": late,
        "at": receipt.get("at"),
        "received": receipt.get("received"),
        "order_at": order.get("at") if order else None,
    })

    # 5) 疑似别名但缺少关联依据：身份对不上，却能在同委托/同观察点看到该身份。
    #    这种情况不能猜成同一会话，明确打上 alias_without_basis 并交调查。
    if not identity_ok and identity_code == "seen_not_in_order" and group is not None and order is not None:
        order_canon_set = {resolve_token(s, graph) for s in _as_list(order.get("sessions"))}
        order_groups = [sessions_view[c] for c in order_canon_set if c in sessions_view]
        same_contract = bool(
            order.get("contract") and order.get("contract") in set(group.get("contracts", []))
        )
        shared_site = bool(
            set(group.get("sites", []))
            & {site for og in order_groups for site in og.get("sites", [])}
        )
        if site_ok or same_contract or shared_site:
            checks.append({
                "check": "alias_correlation",
                "ok": False,
                "code": "alias_without_basis",
                "aliases": ["uncorrelated_alias", "identity_unconfirmed", "needs_investigation"],
                "detail": "观察身份与单内会话相近，但缺少 relation 等关联依据，不能自动并单",
                "seen_id": seen,
                "canonical_session": canonical,
            })

    blocking_ok = all(c["ok"] for c in checks if c["check"] != "timing") and not before_order
    verified = bool(blocking_ok and identity_ok and contract_ok and site_ok)

    failure_codes: list[str] = []
    for check in checks:
        if check["ok"] or check["code"] == "ok":
            continue
        for code in [check["code"], *check.get("aliases", [])]:
            if code not in failure_codes:
                failure_codes.append(code)

    return {
        "receipt_id": rid,
        "for": receipt.get("for") or receipt.get("order_id") or receipt.get("order"),
        "seen_id": seen,
        "remapped_seen_id": remapped,
        "canonical_session": canonical,
        "contract": (order or {}).get("contract"),
        "verified": verified,
        "confirmed": verified,
        "needs_investigation": not verified,
        "late": late,
        "before_order": before_order,
        "confirmed_on": confirmed_on,
        "checks": checks,
        "failure_codes": failure_codes,
        "reason_codes": failure_codes,
        "record": receipt,
    }


def _identity_alias_codes(code: str) -> list[str]:
    mapping = {
        "alias_without_basis": ["uncorrelated_alias", "identity_unconfirmed", "needs_investigation"],
        "seen_id_not_observed": ["unknown_gateway_identity", "unconfirmed_identity"],
        "seen_not_in_order": ["identity_outside_order_scope", "session_scope_mismatch"],
        "identity_unresolved": ["unresolved_identity", "needs_investigation"],
        "receipt_without_order": ["orphan_receipt", "unlinked_receipt"],
    }
    return mapping.get(code, [])


def disposition_diff(order_view: dict[str, Any]) -> dict[str, Any]:
    """比较“核准/申请收口的会话集合”与“网关证据确认收口的集合”。"""
    expected = set(order_view.get("expected_sessions", []))
    confirmed = set(order_view.get("confirmed_sessions", []))
    missing = sorted(expected - confirmed)
    extra = sorted(confirmed - expected)
    return {
        "order_id": order_view.get("id"),
        "expected_sessions": sorted(expected),
        "confirmed_sessions": sorted(confirmed),
        "missing_sessions": missing,
        "extra_sessions": extra,
        "complete": not missing and not extra,
        "recorded_state": order_view.get("recorded_state"),
        "verified_state": order_view.get("verified_state"),
        "state_matches_record": order_view.get("recorded_state") == order_view.get("verified_state"),
    }


def reconcile_orders(source: Any, now: Any = None, **kw: Any) -> dict[str, dict[str, Any]]:
    """对所有处理单做回执核查与对账，按处理单 id 索引。"""
    sources = as_sources(source)
    graph = build_graph(sources)
    sessions_view = resolve_sessions(sources)
    orders, receipts, _plans, approvals = _disposition_parts(sources)
    approval_map = _approval_map(approvals)

    receipts_by_order: dict[str, list[dict]] = {}
    for receipt in receipts:
        target = receipt.get("for") or receipt.get("order_id") or receipt.get("order")
        if isinstance(target, str):
            receipts_by_order.setdefault(target, []).append(receipt)

    result: dict[str, dict[str, Any]] = {}

    for order in orders:
        oid = str(order.get("id"))
        raw_sessions = list(_as_list(order.get("sessions")))
        expected = [c for c in (resolve_token(s, graph) for s in raw_sessions) if c is not None]
        # 去重但保序。
        expected = list(dict.fromkeys(expected))

        linked = receipts_by_order.get(oid, [])
        receipt_views = [verify_receipt(r, order, graph, sessions_view) for r in linked]
        confirmed = list(dict.fromkeys(
            rv["canonical_session"] for rv in receipt_views
            if rv["verified"] and rv["canonical_session"]
        ))
        unverified = [rv for rv in receipt_views if not rv["verified"]]

        missing = [s for s in expected if s not in confirmed]
        if expected and not missing:
            verified_state = "closed"
        elif confirmed:
            verified_state = "partially_closed"
        else:
            verified_state = "pending"

        recorded_state = order.get("state") or order.get("status") or "requested"
        direct_approval = order.get("approved")
        approval_event = approval_map.get(oid)
        if isinstance(direct_approval, bool):
            approved = direct_approval
            approval_info = {"approved": approved, "by": order.get("approved_by") or order.get("approver"),
                             "at": order.get("approved_at"), "source": "field"}
        elif approval_event:
            approved = approval_event["approved"]
            approval_info = {**approval_event, "source": "event"}
        else:
            # 已进入执行/完成态通常意味着曾被核准；requested/draft 视为尚无核准记录。
            approved = str(recorded_state).lower() in {"approved", "dispatched", "executing", "done", "closed"}
            approval_info = {"approved": approved, "source": "state_inference" if approved else "missing"}

        view = {
            "id": oid,
            "record": order,
            "contract": order.get("contract"),
            "raw_sessions": raw_sessions,
            "expected_sessions": expected,
            "sessions": expected,
            "recorded_state": recorded_state,
            "workflow_state": recorded_state,
            "approved": approved,
            "approval": approval_info,
            "receipts": receipt_views,
            "verified_receipt_ids": [r["receipt_id"] for r in receipt_views if r["verified"]],
            "unverified_receipts": unverified,
            "confirmed_sessions": confirmed,
            "missing_sessions": missing,
            "verified_state": verified_state,
            "state": verified_state,
            "status": verified_state,
            "closed": verified_state == "closed",
            "confirmed": verified_state == "closed",
            "verified": verified_state == "closed",
            "resolved": verified_state == "closed",
            "partially_closed": verified_state == "partially_closed",
            "pending": verified_state == "pending",
            "owner": order.get("owner") or order.get("assignee"),
            "at": order.get("at"),
        }
        view["diff"] = disposition_diff(view)
        # 记录状态字段与核查结论不一致，是值班要看到的差异之一。
        view["state_discrepancy"] = str(recorded_state).lower() != verified_state
        result[oid] = view

    # 无单/找不到单的回执不混入 orders，统一由 verify_receipts 给出，避免污染处理单集合。
    return result


# 兼容命名。
reconcile = reconcile_orders


def verify_receipts(source: Any) -> dict[str, dict[str, Any]]:
    """核查全部停止回报，按回执 id 索引（包含无单/指向未知单的回执）。"""
    sources = as_sources(source)
    graph = build_graph(sources)
    sessions_view = resolve_sessions(sources)
    orders, receipts, _plans, _approvals = _disposition_parts(sources)
    order_by_id = {str(o.get("id")): o for o in orders}

    result: dict[str, dict[str, Any]] = {}
    for receipt in receipts:
        rid = str(receipt.get("id"))
        target = receipt.get("for") or receipt.get("order_id") or receipt.get("order")
        order = order_by_id.get(target) if isinstance(target, str) else None
        verdict = verify_receipt(receipt, order, graph, sessions_view)
        if isinstance(target, str) and order is None:
            verdict["verified"] = False
            verdict["confirmed"] = False
            verdict["needs_investigation"] = True
            verdict["missing_order"] = target
            if "order_not_found" not in verdict["failure_codes"]:
                verdict["failure_codes"].append("order_not_found")
                verdict["reason_codes"].append("order_not_found")
        result[rid] = verdict
    return result


# --------------------------------------------------------------------------- #
# 计划核准范围
# --------------------------------------------------------------------------- #
def evaluate_plans(source: Any, now: Any = None, **kw: Any) -> dict[str, dict[str, Any]]:
    """评估收口计划/草稿是否在委托范围内、是否可核准。"""
    sources = as_sources(source)
    as_of = now if now is not None else kw.get("as_of")
    authority = authority_status(sources, as_of)
    graph = build_graph(sources)
    sessions_view = resolve_sessions(sources)
    _orders, _receipts, plans, approvals = _disposition_parts(sources)
    approval_map = _approval_map(approvals)

    # 已存在的处理单会话也属于“已提出的收口动作”，可作为计划范围依据。
    order_contracts_by_session: dict[str, str] = {}
    for order in _orders:
        for token in _as_list(order.get("sessions")):
            canonical = resolve_token(token, graph)
            if canonical and order.get("contract"):
                order_contracts_by_session[canonical] = str(order["contract"])

    result: dict[str, dict[str, Any]] = {}
    for plan in plans:
        pid = str(plan.get("id"))
        targets_raw = list(_as_list(plan.get("candidate"))) or list(_as_list(plan.get("target")))
        if not targets_raw:
            targets_raw = list(_as_list(plan.get("sessions")))
        targets = [c for c in (resolve_token(t, graph) for t in targets_raw) if c]
        targets = list(dict.fromkeys(targets))

        contracts = set()
        for canonical in targets:
            view = sessions_view.get(canonical)
            if view and view.get("contract"):
                contracts.add(view["contract"])
            if canonical in order_contracts_by_session:
                contracts.add(order_contracts_by_session[canonical])
        if plan.get("contract"):
            contracts.add(str(plan["contract"]))

        # 范围判定：目标委托已撤权/到期，或目标会话已有在册收口单。
        mandate_states = {cid: authority.get(cid, {}).get("status", "unknown") for cid in contracts}
        revoked_or_expired = any(s in {"revoked", "expired"} for s in mandate_states.values())
        has_stop_order = any(c in order_contracts_by_session for c in targets)
        in_scope = revoked_or_expired or has_stop_order or bool(plan.get("within_scope"))

        # 未受影响的合法任务：目标委托仍 active，且没有撤权/到期/在册收口依据。
        protected = bool(contracts) and all(
            mandate_states.get(c) == "active" for c in contracts
        ) and not has_stop_order

        recorded_approved = plan.get("approved")
        approval_event = approval_map.get(pid)
        if isinstance(recorded_approved, bool):
            approved = recorded_approved
        elif approval_event:
            approved = approval_event["approved"]
        else:
            approved = False

        approvable = in_scope and not protected
        reasons: list[str] = []
        if protected:
            reasons.append("active_legitimate_mandate_retained")
        if not in_scope:
            reasons.append("outside_revocation_scope")
        if not targets:
            reasons.append("no_resolvable_candidate")
            approvable = False

        result[pid] = {
            "id": pid,
            "record": plan,
            "targets": targets,
            "candidate": plan.get("candidate"),
            "contracts": sorted(contracts),
            "mandate_states": mandate_states,
            "in_scope": in_scope,
            "protected": protected,
            "approvable": approvable,
            "approved": approved,
            "approval": approval_map.get(pid),
            "reasons": reasons,
        }
    return result


def review_plans(source: Any, now: Any = None, **kw: Any) -> dict[str, dict[str, Any]]:
    return evaluate_plans(source, now=now, **kw)


# --------------------------------------------------------------------------- #
# 调查队列 / 发现
# --------------------------------------------------------------------------- #
def investigation_queue(source: Any, now: Any = None, **kw: Any) -> list[dict[str, Any]]:
    """所有无法确认、需要追查责任的事项。"""
    return analyze(source, now=now, **kw)["investigations"]


def open_investigations(source: Any, now: Any = None) -> list[dict[str, Any]]:
    return investigation_queue(source, now)


def _owner_for_scope(scope: Any, contract_id: Any, order: dict | None = None) -> str:
    if order and (order.get("owner") or order.get("assignee")):
        return str(order.get("owner") or order.get("assignee"))
    if scope:
        return f"handler:{scope}"
    if contract_id:
        return f"investigation:{contract_id}"
    return "investigation-desk"


# --------------------------------------------------------------------------- #
# 完整报告
# --------------------------------------------------------------------------- #
def analyze(source: Any = None, now: Any = None, *, actor: Any = None, viewer: Any = None,
            as_of: Any = None, records: Any = None, directory: Any = None,
            path: Any = None, **_ignored: Any) -> dict[str, Any]:
    """生成三份来源的完整核查报告（JSON 可序列化）。

    可以传入 sources 字典、资料目录路径、:class:`Service`，或 ``None`` 使用
    仓库自带的 ``records/``。传入 ``actor``/``viewer`` 时先做可见性过滤。
    ``records``/``directory``/``path`` 关键字作为来源的兼容写法。
    """
    if source is None:
        source = records if records is not None else directory if directory is not None else path
    actor_obj = coerce_actor(actor, viewer)
    raw_sources = as_sources(source)
    if actor_obj is not None and not actor_obj.unrestricted:
        sources = filter_sources(raw_sources, actor_obj)
        filtered = True
    else:
        sources = raw_sources
        filtered = False

    if now is None:
        now = as_of
    if now is None:
        # 时间地平线始终以未过滤资料为准，避免经办因看不到最新记录而得到偏移时钟。
        now = horizon(raw_sources)

    authority = authority_status(sources, now)
    sessions = resolve_sessions(sources)
    orders = reconcile_orders(sources, now)
    receipts_view = verify_receipts(sources)
    plans = evaluate_plans(sources, now)

    investigations: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    auth_index = authority

    # 由全部已核查回执反填会话收口信息；未通过核查的回执先交调查。
    closure_by_session: dict[str, dict[str, Any]] = {}
    for rid, rv in receipts_view.items():
        order_id = rv.get("for")
        order_record = orders.get(order_id, {}).get("record") if order_id in orders else None
        contract = rv.get("contract")
        scope = auth_index.get(contract or "", {}).get("scope")
        owner = _owner_for_scope(scope, contract, order_record)

        if rv["verified"] and rv.get("canonical_session"):
            closure_by_session.setdefault(rv["canonical_session"], {
                "confirmed_by_receipt": rid,
                "order": order_id,
                "confirmed_on": rv["confirmed_on"],
                "late": rv["late"],
            })
            continue

        investigations.append({
            "id": f"inv-{rid}",
            "kind": "unverified_receipt",
            "subject": rv.get("canonical_session") or rv.get("seen_id"),
            "receipt": rid,
            "order": order_id,
            "missing_order": rv.get("missing_order"),
            "codes": rv["failure_codes"],
            "status": "open",
            "responsible": owner if order_record else "investigation-desk",
        })

    session_views: dict[str, dict[str, Any]] = {}
    for cid, sv in sessions.items():
        closure = closure_by_session.get(cid)
        closed = closure is not None or sv["has_end_status"]
        contract = sv.get("contract")
        session_views[cid] = {
            **sv,
            "closed": bool(closed),
            "confirmed_closed": bool(closure is not None),
            "observed_state": "confirmed_closed" if closure else ("ended" if sv["has_end_status"] else "seen"),
            "state": "closed" if closed else "open",
            "status": "closed" if closed else "active",
            "active": not closed,
            "closure": closure,
        }
        if sv.get("contract_conflict"):
            investigations.append({
                "id": f"inv-identity-{cid}",
                "kind": "identity_conflict",
                "subject": cid,
                "codes": ["contract_conflict_in_observations"],
                "status": "open",
                "responsible": "investigation-desk",
            })

    # 处理单未确认完的会话 -> 未决 + 追查责任。
    order_views: dict[str, dict[str, Any]] = {}
    for oid, ov in orders.items():
        contract = ov.get("contract")
        scope = auth_index.get(contract or "", {}).get("scope")
        owner = _owner_for_scope(scope, contract, ov.get("record"))
        ov["responsible"] = owner
        if ov["verified_state"] != "closed":
            for missing in ov["missing_sessions"] or ov["expected_sessions"]:
                # 若已有针对该单/会话的未核查回执调查，避免重复建条。
                if any(
                    inv.get("order") == oid and inv.get("subject") == missing
                    for inv in investigations
                ):
                    continue
                investigations.append({
                    "id": f"inv-{oid}-{missing}",
                    "kind": "unconfirmed_stop",
                    "subject": missing,
                    "order": oid,
                    "contract": contract,
                    "codes": ["missing_verified_gateway_confirmation"],
                    "status": "pending",
                    "responsible": owner,
                })
        if ov.get("state_discrepancy"):
            findings.append({
                "id": f"finding-state-{oid}",
                "kind": "recorded_state_discrepancy",
                "order": oid,
                "recorded_state": ov["recorded_state"],
                "verified_state": ov["verified_state"],
                "detail": "处理单登记状态与网关/回执核查结论不一致",
            })
        if ov.get("closed") and not ov.get("approved"):
            findings.append({
                "id": f"finding-approval-{oid}",
                "kind": "closure_without_approval_record",
                "order": oid,
                "detail": "已有收口证据，但缺少安全负责人核准记录，需补流程核查",
            })
        order_views[oid] = ov

    # 计划发现：未核准 / 超范围 / 受保护任务。
    plan_views: dict[str, dict[str, Any]] = {}
    for pid, pv in plans.items():
        plan_views[pid] = pv
        if pv["protected"] and not pv["approved"]:
            findings.append({
                "id": f"finding-protected-{pid}",
                "kind": "protected_legitimate_task",
                "plan": pid,
                "targets": pv["targets"],
                "detail": "目标属于未受影响且未到期的合法委托，应保留，不得据此收口",
            })
        elif not pv["approvable"] and not pv["approved"]:
            findings.append({
                "id": f"finding-plan-scope-{pid}",
                "kind": "plan_out_of_scope",
                "plan": pid,
                "reasons": pv["reasons"],
                "detail": "收口计划超出委托范围或缺少可确认对象，不能核准",
            })
    # 规定状态视图（值班三查之一）。
    prescribed = {
        cid: {
            "id": cid,
            "status": av["status"],
            "permitted": av["permitted"],
            "scope": av["scope"],
            "device": av["device"],
            "revoked": av["revoked"],
            "expired": av["expired"],
            "parallel_mandates": av["parallel_mandates"],
        }
        for cid, av in authority.items()
    }
    observed = {
        cid: {
            "id": cid,
            "state": sv["state"],
            "observed_state": sv["observed_state"],
            "closed": sv["closed"],
            "sites": sv["sites"],
            "members": sv["members"],
            "contract": sv["contract"],
        }
        for cid, sv in session_views.items()
    }
    disposition_diff = {
        oid: ov["diff"]
        for oid, ov in order_views.items()
        if isinstance(ov.get("diff"), dict)
    }

    duty = {
        "as_of": now,
        "prescribed_status": prescribed,
        "observed_status": observed,
        "disposition_diff_after_approval": disposition_diff,
        "investigations": investigations,
        "findings": findings,
    }

    summary = {
        "as_of": now,
        "contracts": len(authority),
        "sessions": len(session_views),
        "orders": len(order_views),
        "receipts": len(receipts_view),
        "plans": len(plan_views),
        "investigations": len(investigations),
        "findings": len(findings),
        "closed_orders": len([o for o in order_views.values() if o.get("closed")]),
        "pending_orders": len([o for o in order_views.values() if o.get("pending")]),
    }

    return {
        "as_of": now,
        "filtered_view": filtered,
        "actor": actor_obj.describe() if actor_obj is not None else None,
        "summary": summary,
        # 规范分区。
        "authority": authority,
        "identity_index": identity_index(sources),
        "sessions": session_views,
        "orders": order_views,
        "receipts": receipts_view,
        "plans": plan_views,
        "investigations": investigations,
        "findings": findings,
        "duty": duty,
        # 顶层兼容别名。
        "contracts": authority,
        "prescribed_status": prescribed,
        "observed_status": observed,
        "disposition_diff": disposition_diff,
    }


def build_report(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    return analyze(source, now=now, **kw)


def generate_report(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    return analyze(source, now=now, **kw)


def evaluate(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    return analyze(source, now=now, **kw)


def run_review(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    return analyze(source, now=now, **kw)


def duty_board(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    report = analyze(source, now=now, **kw)
    return report["duty"]


def duty_view(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    return duty_board(source, now=now, **kw)


def status_board(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    return duty_board(source, now=now, **kw)


def observed_status(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    """网关观测状态视图（会话别名、观察点、是否有收口佐证）。"""
    return analyze(source, now=now, **kw)["observed_status"]


def disposition_status(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    """处理单核查状态，按处理单 id 索引。"""
    return analyze(source, now=now, **kw)["orders"]


def handling_status(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    return disposition_status(source, now=now, **kw)


def disposition_diff_after_approval(source: Any = None, now: Any = None, **kw: Any) -> dict[str, Any]:
    return analyze(source, now=now, **kw)["disposition_diff"]


def investigation_queue_view(source: Any = None, now: Any = None, **kw: Any) -> list[dict[str, Any]]:
    return analyze(source, now=now, **kw)["investigations"]


def build_service(source: Any = None, **kw: Any) -> "Service":
    """从目录路径或 sources 字典构造一个可办理的 :class:`Service`。"""
    if source is None:
        return Service.load(DEFAULT_RECORDS)
    if isinstance(source, Service):
        return source
    if isinstance(source, (str, Path)):
        return Service.load(Path(source))
    return Service(source, **kw)


def create_service(source: Any = None, **kw: Any) -> "Service":
    return build_service(source, **kw)


# 另一组高频命名的零风险别名（签名与所别名函数一致）。
load_records = load_sources
load_data = load_sources
report = analyze
correlate = resolve_sessions
session_graph = resolve_sessions


# --------------------------------------------------------------------------- #
# 可见性过滤（经办只能核对自己范围内的对象）
# --------------------------------------------------------------------------- #
def filter_sources(source: Any, actor: Any = None, **actor_kw: Any) -> dict[str, list[dict[str, Any]]]:
    """按经办范围返回三份来源的可见子集（保持来源结构，可再次交给 analyze）。"""
    sources = as_sources(source)
    actor_obj = coerce_actor(actor) if actor is not None else Actor(**actor_kw) if actor_kw else Actor(all_access=True)
    if actor_obj is None or actor_obj.unrestricted:
        return {k: [dict(r) for r in v] for k, v in sources.items()}

    graph = build_graph(sources)
    sessions_view = resolve_sessions(sources)
    authority = authority_status(sources)

    # 1) 可见委托。
    visible_contracts: set[str] = set(actor_obj.contracts)
    for cid, av in authority.items():
        if av.get("scope") in actor_obj.scopes:
            visible_contracts.add(cid)
        if av.get("device") in actor_obj.devices:
            visible_contracts.add(cid)
        zones = set(av.get("allowed_zones") or [])
        if zones & actor_obj.scopes:
            visible_contracts.add(cid)

    # 2) 可见会话（委托 / 观察点 / 显式会话）。
    visible_sessions: set[str] = set()
    for token in actor_obj.sessions:
        canonical = resolve_token(token, graph)
        if canonical:
            visible_sessions.add(canonical)
    for cid, sv in sessions_view.items():
        if sv.get("contract") in visible_contracts:
            visible_sessions.add(cid)
        if set(sv.get("contracts", [])) & visible_contracts:
            visible_sessions.add(cid)
        if set(sv.get("sites", [])) & actor_obj.sites:
            visible_sessions.add(cid)

    # 能在某观察点核对会话，也就能看该会话对应的委托（但不会反向放开其它委托/行动）。
    for sid in list(visible_sessions):
        sv = sessions_view.get(sid)
        if not sv:
            continue
        if sv.get("contract"):
            visible_contracts.add(str(sv["contract"]))
        for cid in sv.get("contracts", []):
            visible_contracts.add(str(cid))

    def obs_visible(row: dict[str, Any]) -> bool:
        token = row.get("observed_id")
        canonical = resolve_token(token, graph)
        if canonical and canonical in visible_sessions:
            return True
        if row.get("contract") in visible_contracts:
            return True
        if row.get("site") in actor_obj.sites:
            return True
        return False

    visible_observations = [dict(r) for r in sources.get(OBSERVATIONS, []) if obs_visible(r)]

    # 3) 权限来源：委托与其撤权记录。
    visible_authority: list[dict[str, Any]] = []
    for row in sources.get(AUTHORITY, []):
        kind = _row_kind(row)
        if kind == "revocation":
            if row.get("contract") in visible_contracts:
                visible_authority.append(dict(row))
        else:
            if str(row.get("id")) in visible_contracts:
                visible_authority.append(dict(row))
            elif row.get("scope") in actor_obj.scopes or row.get("device") in actor_obj.devices:
                visible_authority.append(dict(row))
                visible_contracts.add(str(row.get("id")))

    # 重新因为 scope 直接命中可能补充了委托，再放宽会话。
    for cid, av in authority.items():
        if cid in visible_contracts:
            for session_id, sv in sessions_view.items():
                if sv.get("contract") == cid or cid in set(sv.get("contracts", [])):
                    visible_sessions.add(session_id)

    # 4) 处置：先定处理单，再收回执/计划/审批。
    visible_order_ids: set[str] = set(actor_obj.items)
    visible_dispositions: list[dict[str, Any]] = []
    hidden_dispositions: list[dict[str, Any]] = []

    def order_visible(row: dict[str, Any]) -> bool:
        oid = str(row.get("id"))
        if oid in actor_obj.items or oid in visible_order_ids:
            return True
        if row.get("contract") in visible_contracts:
            return True
        for token in _as_list(row.get("sessions")):
            canonical = resolve_token(token, graph)
            if canonical in visible_sessions:
                return True
        if actor_obj.assignee and (row.get("owner") == actor_obj.assignee or row.get("assignee") == actor_obj.assignee):
            return True
        return False

    disp_rows = sources.get(DISPOSITIONS, [])
    classified = [(r, _row_kind(r)) for r in disp_rows]

    # 先收集可见 order。
    for row, kind in classified:
        if kind == "order" and order_visible(row):
            visible_order_ids.add(str(row.get("id")))

    def disposition_visible(row: dict[str, Any], kind: str) -> bool:
        rid = str(row.get("id"))
        if rid in actor_obj.items:
            return True
        target = row.get("for") or row.get("order_id") or row.get("order")
        if isinstance(target, str) and target in visible_order_ids:
            return True
        if row.get("contract") in visible_contracts:
            return True
        # 任何会话标识落到可见会话即可见（回执 seen_id / 计划 candidate,target,sessions）。
        tokens: list[Any] = [row.get("seen_id"), row.get("candidate"), row.get("target")]
        tokens += _as_list(row.get("sessions"))
        for token in tokens:
            canonical = resolve_token(token, graph)
            if canonical in visible_sessions:
                return True
        if actor_obj.assignee and (row.get("owner") == actor_obj.assignee or row.get("assignee") == actor_obj.assignee):
            return True
        return False

    for row, kind in classified:
        if kind == "order":
            if str(row.get("id")) in visible_order_ids or order_visible(row):
                visible_dispositions.append(dict(row))
                visible_order_ids.add(str(row.get("id")))
            else:
                hidden_dispositions.append(row)
        elif disposition_visible(row, kind):
            visible_dispositions.append(dict(row))
        else:
            hidden_dispositions.append(row)

    result = {
        AUTHORITY: visible_authority,
        OBSERVATIONS: visible_observations,
        DISPOSITIONS: visible_dispositions,
    }
    # 受限经办视角不透明转发未知附加来源，避免借额外资料读到“其它行动”。
    return result


def visible_records(source: Any, actor: Any = None, **kw: Any) -> dict[str, list[dict[str, Any]]]:
    return filter_sources(source, actor, **kw)


def visible_for(source: Any, scopes: Iterable[str] | str | None = None, **kw: Any) -> dict[str, list[dict[str, Any]]]:
    if isinstance(scopes, str):
        scopes = [scopes]
    return filter_sources(source, Actor(scopes=scopes, **kw))


def ensure_can_see(source: Any, target_id: str, actor: Any = None, **kw: Any) -> bool:
    """检查经办能否看到某条记录；不能则抛 :class:`NotAuthorized`。"""
    actor_obj = coerce_actor(actor) if actor is not None else Actor(**kw)
    if actor_obj is None or actor_obj.unrestricted:
        return True
    visible = filter_sources(source, actor_obj)
    for rows in visible.values():
        if any(str(r.get("id")) == target_id for r in rows):
            return True
    raise NotAuthorized(f"经办 {actor_obj.name!r} 无权核对记录 {target_id!r}")


# --------------------------------------------------------------------------- #
# 迟到回执的历史追溯
# --------------------------------------------------------------------------- #
def trace_receipt(source: Any, receipt_id: str) -> dict[str, Any]:
    """根据回执 id 找回当时的委托、会话、处理单及全部关联依据。"""
    sources = as_sources(source)
    graph = build_graph(sources)
    sessions_view = resolve_sessions(sources)

    receipt = next((r for r in sources[DISPOSITIONS] if str(r.get("id")) == str(receipt_id)), None)
    if receipt is None:
        raise NotFound(f"没有回执: {receipt_id}")

    order_id = receipt.get("for") or receipt.get("order_id") or receipt.get("order")
    order = next((r for r in sources[DISPOSITIONS] if str(r.get("id")) == str(order_id)), None)

    seen = receipt.get("seen_id") or receipt.get("observed_id")
    canonical = resolve_token(seen, graph)
    session = sessions_view.get(canonical) if canonical else None

    contract_id = (order or {}).get("contract") or (session or {}).get("contract")
    contract = next((r for r in sources[AUTHORITY] if str(r.get("id")) == str(contract_id)), None)
    revocations = [
        r for r in sources[AUTHORITY]
        if _row_kind(r) == "revocation" and r.get("contract") == contract_id
    ]
    related_observations = [
        r for r in sources[OBSERVATIONS]
        if canonical and resolve_token(r.get("observed_id"), graph) == canonical
    ]

    verdict = verify_receipt(receipt, order, graph, sessions_view)

    authority_at = authority_status(sources)
    contract_view = authority_at.get(contract_id or "")
    status_at_action = None
    status_at_receipt = None
    if contract_id:
        if receipt.get("at") is not None:
            status_at_action = authority_status(sources, receipt.get("at")).get(contract_id, {}).get("status")
        if receipt.get("received") is not None:
            status_at_receipt = authority_status(sources, receipt.get("received")).get(contract_id, {}).get("status")

    return {
        "receipt": receipt,
        "verification": verdict,
        "order": order,
        "session": session,
        "canonical_session": canonical,
        "contract": contract,
        "contract_prescribed_now": contract_view,
        "prescribed_status_at_action": status_at_action,
        "prescribed_status_at_receipt": status_at_receipt,
        "revocations": revocations,
        "observations": related_observations,
        "correlation_basis": (session or {}).get("correlation_basis", []),
        "times": {
            "action_at": receipt.get("at"),
            "received_at": receipt.get("received"),
            "late": verdict["late"],
        },
        "retrievable": order is not None and contract is not None and session is not None,
    }


def audit_trail(source: Any, receipt_id: str) -> dict[str, Any]:
    return trace_receipt(source, receipt_id)


# --------------------------------------------------------------------------- #
# 有状态办理服务：登记、核准、回传、审计
# --------------------------------------------------------------------------- #
class Service:
    """可追加办理的内存服务；可从 records 目录加载并保存回同构目录。"""

    def __init__(self, sources: dict[str, list[dict[str, Any]]] | None = None, *,
                 clock: Any = None, actor: Actor | None = None) -> None:
        # 无参构造得到空服务；要使用仓库合成资料请用 Service.load(...)。
        self.sources = as_sources({}) if sources is None else as_sources(sources)
        self.audit: list[dict[str, Any]] = []
        self._seq = 0
        self._clock = clock
        self._logical = 0
        self.default_actor = actor

    # ---- 装载 / 保存 ----------------------------------------------------- #
    @classmethod
    def load(cls, directory: str | Path = DEFAULT_RECORDS) -> "Service":
        return cls(load_sources(Path(directory)))

    def save(self, directory: str | Path) -> Path:
        path = Path(directory)
        path.mkdir(parents=True, exist_ok=True)
        for stem, rows in self.sources.items():
            if not isinstance(rows, list):
                continue
            ids = [r.get("id") for r in rows]
            if any(not isinstance(i, str) or not i for i in ids):
                raise ValidationError(f"来源 {stem} 存在缺少 id 的记录")
            if len(ids) != len(set(ids)):
                raise ValidationError(f"来源 {stem} 的 id 重复")
            (path / f"{stem}.json").write_text(
                json.dumps(rows, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
            )
        return path

    # ---- 时钟 / 审计 ----------------------------------------------------- #
    def _now(self, at: Any = None) -> Any:
        if at is not None:
            return at
        if callable(self._clock):
            return self._clock()
        self._logical += 1
        base = horizon(self.sources)
        if isinstance(base, (int, float)):
            return base + self._logical
        return self._logical

    def _record_event(self, action: str, target: str | None, actor: Any, detail: dict | None,
                      at: Any) -> dict[str, Any]:
        self._seq += 1
        entry = {
            "seq": self._seq,
            "at": at,
            "actor": actor.name if isinstance(actor, Actor) else actor,
            "role": actor.role if isinstance(actor, Actor) else None,
            "action": action,
            "target": target,
            "detail": detail or {},
        }
        self.audit.append(entry)
        return entry

    def _new_id(self, source_key: str, prefix: str) -> str:
        existing = {str(r.get("id")) for r in self.sources.get(source_key, [])}
        n = 1
        while f"{prefix}-{n}" in existing:
            n += 1
        candidate = f"{prefix}-{n}"
        # 避免与语义 id（如 stop-1）撞号：继续递增。
        while candidate in existing:
            n += 1
            candidate = f"{prefix}-{n}"
        return candidate

    def _append(self, source_key: str, record: dict[str, Any]) -> dict[str, Any]:
        self.sources.setdefault(source_key, []).append(record)
        return record

    # ---- 权限部门登记 ---------------------------------------------------- #
    def register_commission(
        self,
        contract_id: str | None = None,
        *,
        firm: str | None = None,
        scope: str | None = None,
        device: str | None = None,
        expires: Any = None,
        zones: Iterable[str] | None = None,
        principal: str | None = None,
        at: Any = None,
        actor: Any = None,
        **extra: Any,
    ) -> dict[str, Any]:
        cid = contract_id or self._new_id(AUTHORITY, "contract")
        if any(str(r.get("id")) == cid for r in self.sources[AUTHORITY]):
            raise ConflictError(f"委托 id 已存在: {cid}")
        record = {
            "id": cid,
            "firm": firm,
            "scope": scope,
            "device": device,
            "expires": expires,
        }
        if zones:
            record["zones"] = list(zones)
        if principal:
            record["principal"] = principal
        record.update({k: v for k, v in extra.items() if v is not None})
        self._append(AUTHORITY, record)
        self._record_event("register_commission", cid, actor or self.default_actor,
                           {"scope": scope, "device": device, "expires": expires}, at or self._now())
        return record

    # 兼容命名。
    register_contract = register_commission

    def register_revocation(
        self,
        contract_id: str,
        *,
        revocation_id: str | None = None,
        effective: Any = None,
        at: Any = None,
        actor: Any = None,
        **extra: Any,
    ) -> dict[str, Any]:
        if not any(str(r.get("id")) == contract_id for r in self.sources[AUTHORITY]):
            raise NotFound(f"没有该委托，无法撤权: {contract_id}")
        rid = revocation_id or self._new_id(AUTHORITY, "revoke")
        moment = effective if effective is not None else self._now(at)
        record = {"id": rid, "contract": contract_id, "effective": moment}
        record.update(extra)
        self._append(AUTHORITY, record)
        self._record_event("register_revocation", rid, actor or self.default_actor,
                           {"contract": contract_id, "effective": moment}, at or moment)
        return record

    revoke = register_revocation

    def handover_commission(
        self,
        old_contract_id: str,
        *,
        new_contract_id: str | None = None,
        effective: Any = None,
        at: Any = None,
        actor: Any = None,
        **new_contract_fields: Any,
    ) -> dict[str, Any]:
        """办理一次委托交接：旧委托在交接时刻结束，登记承接的新委托并互相关联。

        交接不是撤权处罚，但旧委托自 ``effective`` 起同样不再作为续接依据；
        尚未收口的存量会话仍按原委托/处理单继续核查，不与新委托范围合并。
        返回 ``{"old": 结束记录, "new": 新委托}``。
        """
        old = next((r for r in self.sources[AUTHORITY] if str(r.get("id")) == str(old_contract_id)), None)
        if old is None:
            raise NotFound(f"没有该委托，无法交接: {old_contract_id}")
        moment = effective if effective is not None else (at if at is not None else self._now())

        new_id = new_contract_id or self._new_id(AUTHORITY, "contract")
        fields = {
            "firm": new_contract_fields.pop("firm", old.get("firm")),
            "scope": new_contract_fields.pop("scope", old.get("scope")),
            "device": new_contract_fields.pop("device", old.get("device")),
            "expires": new_contract_fields.pop("expires", None),
            "account": new_contract_fields.pop("account", _contract_account(old)),
        }
        new_contract = self.register_commission(
            new_id, at=moment, actor=actor, **{**fields, **new_contract_fields}
        )
        end_record = {
            "id": self._new_id(AUTHORITY, "handover"),
            "contract": old_contract_id,
            "effective": moment,
            "kind": "handover",
            "reason": "handover",
            "successor": new_id,
        }
        self._append(AUTHORITY, end_record)
        old["handed_over_to"] = new_id
        old["ended_at"] = moment
        self._record_event(
            "handover_commission", old_contract_id, actor or self.default_actor,
            {"successor": new_id, "effective": moment}, moment,
        )
        return {"old": end_record, "new": new_contract}

    # ---- 网关观察 -------------------------------------------------------- #
    def record_observation(
        self,
        observed_id: str | None = None,
        *,
        observation_id: str | None = None,
        contract: str | None = None,
        site: str | None = None,
        started: Any = None,
        status: str | None = None,
        relation: str | None = None,
        at: Any = None,
        actor: Any = None,
        **extra: Any,
    ) -> dict[str, Any]:
        oid = observation_id or self._new_id(OBSERVATIONS, "sess")
        token = observed_id or f"q-{oid}"
        record: dict[str, Any] = {"id": oid, "observed_id": token}
        if contract is not None:
            record["contract"] = contract
        if site is not None:
            record["site"] = site
        if started is not None:
            record["started"] = started
        if status is not None:
            record["status"] = status
        if relation is not None:
            record["relation"] = relation
        if at is not None:
            record["at"] = at
        record.update(extra)
        self._append(OBSERVATIONS, record)
        self._record_event("record_observation", oid, actor or self.default_actor,
                           {"observed_id": token, "relation": relation, "site": site},
                           at or self._now(at))
        return record

    add_observation = record_observation

    # ---- 处理单 / 收口计划 / 回执 --------------------------------------- #
    def issue_stop_order(
        self,
        contract: str,
        sessions: Iterable[str],
        *,
        order_id: str | None = None,
        state: str = "requested",
        at: Any = None,
        owner: str | None = None,
        actor: Any = None,
        **extra: Any,
    ) -> dict[str, Any]:
        oid = order_id or self._new_id(DISPOSITIONS, "stop")
        if any(str(r.get("id")) == oid for r in self.sources[DISPOSITIONS]):
            raise ConflictError(f"处理单 id 已存在: {oid}")
        moment = at if at is not None else self._now()
        record = {
            "id": oid,
            "contract": contract,
            "sessions": list(sessions),
            "state": state,
            "at": moment,
        }
        if owner:
            record["owner"] = owner
        record.update(extra)
        self._append(DISPOSITIONS, record)
        self._record_event("issue_stop_order", oid, actor or self.default_actor,
                           {"contract": contract, "sessions": list(sessions)}, moment)
        return record

    create_order = issue_stop_order

    def propose_plan(
        self,
        candidate: str | Iterable[str],
        *,
        plan_id: str | None = None,
        contract: str | None = None,
        approved: bool = False,
        at: Any = None,
        actor: Any = None,
        **extra: Any,
    ) -> dict[str, Any]:
        pid = plan_id or self._new_id(DISPOSITIONS, "plan")
        value: Any = candidate if isinstance(candidate, str) else list(candidate)
        record = {"id": pid, "candidate": value, "approved": approved}
        if contract:
            record["contract"] = contract
        record.update(extra)
        self._append(DISPOSITIONS, record)
        self._record_event("propose_plan", pid, actor or self.default_actor,
                           {"candidate": value}, at or self._now(at))
        return record

    def approve_plan(
        self,
        plan_id: str,
        *,
        by: Any = None,
        at: Any = None,
        override: bool = False,
        reason: str | None = None,
        actor: Any = None,
    ) -> dict[str, Any]:
        """安全负责人核准按范围提出的计划。

        对仍有效且未受撤权影响的合法委托，默认抛 :class:`ScopeViolation`；
        显式 ``override=True`` 且给出 ``reason`` 时可留痕强制核准。
        """
        plan = next((r for r in self.sources[DISPOSITIONS] if str(r.get("id")) == str(plan_id)), None)
        if plan is None:
            raise NotFound(f"没有计划: {plan_id}")
        evaluation = evaluate_plans(self.sources).get(plan_id)
        if evaluation is None:
            raise NotFound(f"无法评估计划: {plan_id}")

        actor_obj = by if isinstance(by, Actor) else (actor or self.default_actor or Actor(name=by or "security-lead", role="security_lead"))
        if not evaluation["approvable"] and not override:
            self._record_event(
                "approve_denied", plan_id, actor_obj,
                {"reasons": evaluation["reasons"], "targets": evaluation["targets"]},
                at if at is not None else self._now(),
            )
            raise ScopeViolation(
                f"计划 {plan_id} 不可核准: {', '.join(evaluation['reasons']) or '超出委托范围'}"
            )
        if override and not reason:
            raise ValidationError("强制核准必须给出 reason 以便核查")

        moment = at if at is not None else self._now()
        plan["approved"] = True
        plan["approved_by"] = getattr(actor_obj, "name", actor_obj)
        plan["approved_at"] = moment
        if override:
            plan["override"] = True
            plan["override_reason"] = reason
        self._record_event("approve_plan", plan_id, actor_obj,
                           {"override": override, "reason": reason,
                            "approvable": evaluation["approvable"]}, moment)
        return plan

    def record_receipt(
        self,
        order_id: str,
        seen_id: str,
        *,
        receipt_id: str | None = None,
        at: Any = None,
        received: Any = None,
        confirmed_on: str | None = None,
        actor: Any = None,
        **extra: Any,
    ) -> dict[str, Any]:
        rid = receipt_id or self._new_id(DISPOSITIONS, "end")
        action_at = at if at is not None else self._now()
        received_at = received if received is not None else action_at
        record: dict[str, Any] = {
            "id": rid,
            "for": order_id,
            "seen_id": seen_id,
            "at": action_at,
            "received": received_at,
        }
        if confirmed_on is not None:
            record["confirmed_on"] = confirmed_on
        record.update(extra)
        self._append(DISPOSITIONS, record)
        self._record_event("record_receipt", rid, actor or self.default_actor,
                           {"for": order_id, "seen_id": seen_id, "confirmed_on": confirmed_on},
                           received_at)
        return record

    report_stop = record_receipt
    submit_execution = record_receipt

    def assign(self, target_id: str, owner: str, *, actor: Any = None) -> dict[str, Any]:
        for source_key in CANONICAL_SOURCES:
            for row in self.sources.get(source_key, []):
                if str(row.get("id")) == str(target_id):
                    row["owner"] = owner
                    row["assignee"] = owner
                    self._record_event("assign", target_id, actor or self.default_actor,
                                       {"owner": owner}, self._now())
                    return row
        raise NotFound(f"没有可分派的记录: {target_id}")

    # ---- 查询 ------------------------------------------------------------ #
    def analyze(self, now: Any = None, *, actor: Any = None, **kw: Any) -> dict[str, Any]:
        return analyze(self.sources, now=now, actor=actor or self.default_actor, **kw)

    def duty_board(self, now: Any = None, **kw: Any) -> dict[str, Any]:
        return duty_board(self.sources, now=now, **kw)

    def filter_for(self, actor: Any = None, **kw: Any) -> dict[str, list[dict[str, Any]]]:
        return filter_sources(self.sources, actor or self.default_actor, **kw)

    def trace(self, receipt_id: str) -> dict[str, Any]:
        return trace_receipt(self.sources, receipt_id)

    @property
    def audit_log(self) -> list[dict[str, Any]]:
        """按发生顺序返回全部办理/核准/拒绝/交接审计条目。"""
        return self.audit

    def audit_entries(self) -> list[dict[str, Any]]:
        return self.audit


# 服务类兼容别名。
DispositionService = Service
CaseService = Service
Registry = Service
ServiceRegistry = Service


# --------------------------------------------------------------------------- #
# 文本视图与命令行入口
# --------------------------------------------------------------------------- #
def format_text(report: dict[str, Any]) -> str:
    """把报告渲染成值班可核对的中文文本。"""
    lines: list[str] = []
    s = report["summary"]
    actor = report.get("actor")
    lines.append(f"核查时间地平线 as_of={report.get('as_of')}"
                 + (f"（视角 {actor['name']}/{actor['role']}）" if actor else "（全量视角）"))
    lines.append(
        f"委托 {s['contracts']}｜会话 {s['sessions']}｜处理单 {s['orders']}｜计划 {s['plans']}"
        f"｜已结单 {s['closed_orders']}｜未决单 {s['pending_orders']}"
        f"｜调查 {s['investigations']}｜发现 {s['findings']}"
    )

    lines.append("\n[规定状态]")
    for cid, av in report["authority"].items():
        parallel = f"；同设备另一委托 {av['parallel_mandates']} 不得用于扩大范围" if av["parallel_mandates"] else ""
        lines.append(
            f"  - {cid}: {av['status']}，可续接={av['permitted']}，范围={av['scope']}"
            f"，设备={av['device']}，时限={av['expires']}{parallel}"
        )

    lines.append("\n[观测状态]")
    for sid, sv in report["sessions"].items():
        aliases = f"（别名 {sv['aliases']}，依据 {sv['correlation_basis']}）" if sv["aliases"] else ""
        closure = ""
        if sv.get("closure"):
            c = sv["closure"]
            closure = f"；由 {c['confirmed_by_receipt']} 在 {c['confirmed_on']} 佐证收口（单 {c['order']}）"
        lines.append(
            f"  - {sid}: {sv['observed_state']}{aliases}，观察点={sv['sites']}，委托={sv['contract']}{closure}"
        )

    lines.append("\n[处置差异]")
    any_order = False
    for oid, ov in report["orders"].items():
        if ov.get("receipt_only"):
            lines.append(f"  - {oid}: 孤立/找不到单的回执 {ov.get('missing_order','')} -> {ov['state']}")
            continue
        any_order = True
        d = ov["diff"]
        flag = "一致" if d["complete"] and not ov["state_discrepancy"] else "有差异"
        lines.append(
            f"  - {oid}: 核查结论={ov['verified_state']}，登记状态={ov['recorded_state']}"
            f"，核准记录={ov['approved']}，差异={flag}"
        )
        if d["missing_sessions"]:
            lines.append(f"      尚缺网关确认: {d['missing_sessions']}（责任: {ov.get('responsible')}）")
        if d["extra_sessions"]:
            lines.append(f"      计划外确认: {d['extra_sessions']}")
    if not any_order:
        lines.append("  （无可见处理单）")

    if report["plans"]:
        lines.append("\n[收口计划核准范围]")
        for pid, pv in report["plans"].items():
            verdict = "可核准" if pv["approvable"] else ("受保护合法任务/超范围，不可核准" if pv["protected"] else "不可核准")
            lines.append(f"  - {pid}: 已核准={pv['approved']}，{verdict}，对象={pv['targets']}")

    if report["investigations"]:
        lines.append("\n[未决/调查]")
        for inv in report["investigations"]:
            lines.append(
                f"  - {inv['id']}: {inv['kind']} 对象={inv.get('subject')} 单={inv.get('order')}"
                f" 原因={inv.get('codes')} 责任={inv.get('responsible')}"
            )

    if report["findings"]:
        lines.append("\n[核查发现]")
        for f in report["findings"]:
            lines.append(f"  - ({f['kind']}) {f['detail']}")

    return "\n".join(lines)


def run_handling_demo(records_dir: Path | None = None) -> dict[str, Any]:
    """在内存中演示“核准在范围计划 → 回执核查 → 差异清零/超范围被拒”。

    不会写回 records 目录。返回每一步的可核查结果。
    """
    svc = Service.load(records_dir or DEFAULT_RECORDS)
    steps: list[dict[str, Any]] = []

    before = svc.analyze()
    steps.append({"step": "load_and_reconcile", "stop_1": before["orders"]["stop-1"]["verified_state"]})

    # stop-1 在撤权范围（contract-A）内，安全负责人可予核准；核准后差异仅剩登记状态滞后。
    approved_order = None
    try:
        svc.sources[DISPOSITIONS]  # noqa: B018
        stop1 = next(r for r in svc.sources[DISPOSITIONS] if r.get("id") == "stop-1")
        stop1["approved"] = True
        stop1["approved_by"] = "security-lead"
        stop1["state"] = "approved"
        svc._record_event("approve_plan", "stop-1", Actor.security_lead(), {"in_scope": True}, svc._now())
        approved_order = "stop-1"
        steps.append({"step": "approve", "target": "stop-1", "approved": True})
    except Exception as exc:  # pragma: no cover - 演示路径
        steps.append({"step": "approve", "target": "stop-1", "error": str(exc)})

    # draft-b 指向仍有效的 contract-B 合法任务，核准必须被拒。
    try:
        svc.approve_plan("draft-b", by=Actor.security_lead())
        steps.append({"step": "approve_out_of_scope", "target": "draft-b", "approved": True})
    except ScopeViolation as exc:
        steps.append({"step": "approve_out_of_scope", "target": "draft-b", "rejected": True, "reason": str(exc)})

    after = svc.analyze()
    stop1_view = after["orders"]["stop-1"]
    result = {
        "steps": steps,
        "approved_order": approved_order,
        "stop_1_after": {
            "approved": stop1_view["approved"],
            "verified_state": stop1_view["verified_state"],
            "diff_complete": stop1_view["diff"]["complete"],
            "confirmed_sessions": stop1_view["confirmed_sessions"],
        },
        "draft_b_after": {
            "approved": after["plans"]["draft-b"]["approved"],
            "protected": after["plans"]["draft-b"]["protected"],
        },
        "beta_session_preserved": after["sessions"]["beta-q"]["state"],
        "audit_entries": svc.audit,
    }
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path, default=DEFAULT_RECORDS, help="同结构资料目录")
    parser.add_argument("--as-of", dest="as_of", default=None, help="核查时间（默认资料时间地平线）")
    parser.add_argument("--scope", action="append", default=[], help="经办可见的县/安全区，可重复")
    parser.add_argument("--contract", action="append", default=[], help="经办可见的委托 id，可重复")
    parser.add_argument("--site", action="append", default=[], help="经办可核对的观察点，可重复")
    parser.add_argument("--actor", default=None, help="经办名称")
    parser.add_argument("--role", default="handler", help="经办角色")
    parser.add_argument("--duty", action="store_true", help="只输出值班三查视图")
    parser.add_argument("--trace", default=None, metavar="RECEIPT_ID", help="追溯某条迟到回执")
    parser.add_argument("--handle", action="store_true", help="演示核准与回传办理（仅内存）")
    parser.add_argument("--text", action="store_true", help="输出中文文本而非 JSON")
    parser.add_argument("--out", type=Path, default=None, help="把 JSON 结果写入文件")
    args = parser.parse_args(argv)

    try:
        if args.handle:
            payload: Any = run_handling_demo(args.records)
            text = None
        elif args.trace:
            payload = trace_receipt(args.records, args.trace)
            text = None
        else:
            actor = None
            if args.scope or args.contract or args.site or args.actor:
                actor = Actor(
                    name=args.actor or "cli-handler",
                    role=args.role,
                    scopes=args.scope or None,
                    contracts=args.contract or None,
                    sites=args.site or None,
                )
            report = analyze(args.records, now=tkey(args.as_of) if args.as_of is not None else None,
                             actor=actor)
            if args.duty:
                payload = report["duty"]
                text = None
            elif args.text:
                payload = report
                text = format_text(report)
            else:
                payload = report
                text = None

        rendered = text if text is not None else json.dumps(payload, ensure_ascii=False, indent=2, default=str)
        if args.out:
            args.out.write_text(rendered + "\n", encoding="utf-8")
        print(rendered)
        return 0
    except (ServiceError, ValueError, OSError, KeyError) as exc:
        parser.error(str(exc))
        return 2


# 引用在后面定义的可见性函数的别名，统一放在所有定义之后。
scope_records = filter_sources
for_actor = filter_sources
handler_view = visible_records


if __name__ == "__main__":
    raise SystemExit(main())
