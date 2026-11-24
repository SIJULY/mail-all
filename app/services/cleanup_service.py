"""清理服务模块。

2026-11-24 用户要求取消自动清理：不再删除超过 1000 封的旧邮件，
也不再清理 30 天以上的回收站；手动删除不受影响。
run_cleanup_if_needed 保留为空操作，调用处（message_service）不用改。
"""


def run_cleanup_if_needed():
    return
