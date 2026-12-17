"""dev 模式默认 uid（回归分节，由 tests-regress.py 导入执行）。"""
from regresslib import *

# dev 模式默认 uid
def _test_dev_uid():
    """dev 开关开启且无 header 时 _uid() 补默认 uid；关闭时仍返回空串被 401 拒绝。"""
    class _Req:
        def __init__(self, headers):
            self.headers = headers

    # 用轻量 mock 取 Handler._uid，避免起 HTTP；直接引用而非 dir() 猜类，防止测错对象。
    handler_cls = server.Handler
    with acl_mocks(dev_acl='1'):
        assert handler_cls._uid(_Req({})) == '1000', 'dev 开启应补默认 uid'
        assert handler_cls._uid(_Req({'X-Trim-Userid': '123'})) == '123', 'dev 下不得覆盖网关 uid'
    with acl_mocks(dev_acl=None):
        assert handler_cls._uid(_Req({})) == '', '开关关闭时无 header 必须保持空（被 401）'
    with acl_mocks(dev_acl='off'):
        assert handler_cls._uid(_Req({})) == '', '开关值非真时无 header 必须保持空'
    return 'dev 开关补默认 uid，关闭/非真值仍拒绝无 uid 请求'


check('dev mode default uid', _test_dev_uid)
