#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""YuZip 后端兼容入口：实现已拆分到 ``yuzip_server`` 包。

旧脚本与回归测试仍 ``import server``，并常通过 ``server.XXX = ...`` 做模块级重绑；
本模块用 ``__getattr__/__setattr__`` 把符号读写转发给真正拥有它的职责模块。
"""

import collections
import os
import tempfile
import types
import sys as _sys

from yuzip_server import _OWNERS
from yuzip_server.http_server import main


class _ServerModule(types.ModuleType):
    """把模块属性读写转发到拥有该符号的职责模块。"""

    def __getattribute__(self, name):
        if not name.startswith("__"):
            md = types.ModuleType.__getattribute__(self, "__dict__")
            owners = md.get("_OWNERS")
            if owners is not None:
                owner = owners.get(name)
                if owner is not None:
                    return getattr(owner, name)
        return types.ModuleType.__getattribute__(self, name)

    def __getattr__(self, name):
        owner = _OWNERS.get(name)
        if owner is not None:
            return getattr(owner, name)
        raise AttributeError("module %r has no attribute %r" % (self.__name__, name))

    def __setattr__(self, name, value):
        owner = _OWNERS.get(name)
        if owner is not None:
            setattr(owner, name, value)
            return
        super().__setattr__(name, value)

    def __delattr__(self, name):
        owner = _OWNERS.get(name)
        if owner is not None:
            delattr(owner, name)
            return
        super().__delattr__(name)

    def __dir__(self):
        return sorted(set(super().__dir__()) | set(_OWNERS))


_mod = _sys.modules.get(__name__)
if _mod is not None:
    _mod.__class__ = _ServerModule
    # 让 mock.patch.object 把转发符号视为模块自带属性，退出时能按原值恢复
    for _sym, _owner in _OWNERS.items():
        _mod.__dict__.setdefault(_sym, getattr(_owner, _sym))

if __name__ == "__main__":
    main()
