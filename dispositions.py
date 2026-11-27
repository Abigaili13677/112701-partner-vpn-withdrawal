"""dispositions — 兼容入口，规范实现见 :mod:`service`。"""
from service import *  # noqa: F401,F403
import service as _service

for _name in dir(_service):
    if not _name.startswith("_"):
        globals()[_name] = getattr(_service, _name)
