"""读取独立的本地来源资料。"""
import argparse
import json
from pathlib import Path


def load_sources(directory):
    sources = {}
    for path in sorted(directory.glob("*.json")):
        rows = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(rows, list) or any(not isinstance(row, dict) for row in rows):
            raise ValueError(f"{path.name} 需要对象数组")
        identifiers = [row.get("id") for row in rows]
        if any(not isinstance(key, str) or not key for key in identifiers):
            raise ValueError(f"{path.name} 缺少记录标识")
        if len(identifiers) != len(set(identifiers)):
            raise ValueError(f"{path.name} 的记录标识重复")
        sources[path.stem] = rows
    if not sources:
        raise ValueError("没有本地资料")
    return sources


def describe(sources):
    return [{"source": name, "count": len(rows), "ids": [row["id"] for row in rows]}
            for name, rows in sources.items()]


def read_page(sources, name, offset, limit):
    if offset < 0 or not 1 <= limit <= 50:
        raise ValueError("分页范围无效")
    if name not in sources:
        raise ValueError("来源不存在")
    rows = sources[name]
    end = offset + limit
    return {"source": name, "records": rows[offset:end],
            "next_offset": end if end < len(rows) else None}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--records", type=Path, default=Path(__file__).with_name("records"))
    parser.add_argument("--source")
    parser.add_argument("--offset", type=int, default=0)
    parser.add_argument("--limit", type=int, default=20)
    args = parser.parse_args()
    try:
        sources = load_sources(args.records)
        result = (describe(sources) if args.source is None
                  else read_page(sources, args.source, args.offset, args.limit))
    except (ValueError, OSError) as error:
        parser.error(str(error))
    print(json.dumps(result, ensure_ascii=False))


def __getattr__(name):
    """惰性转出领域服务 API，兼容 ``from records_view import analyze`` 等写法。

    使用 PEP 562 模块级 ``__getattr__`` 而非文件顶部导入，避免与 :mod:`service`
    之间的循环导入；只有真正请求这些名字时才加载服务模块。
    """
    if name.startswith("_"):
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    try:
        import service as _service
    except Exception:  # pragma: no cover - 服务模块缺失时不影响基础读取入口
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    try:
        value = getattr(_service, name)
    except AttributeError:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}") from None
    globals()[name] = value
    return value


if __name__ == "__main__":
    main()
