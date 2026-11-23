"""应用设置持久化模块。"""

from app.repositories.db import get_db_conn


def get_app_setting(key: str, default: str = "") -> str:
    conn = get_db_conn()
    try:
        row = conn.execute("SELECT value FROM app_settings WHERE key = ?", (key,)).fetchone()
        if row and row["value"] is not None:
            return str(row["value"])
        return default
    finally:
        conn.close()


def set_app_setting(key: str, value: str) -> None:
    conn = get_db_conn()
    try:
        conn.execute(
            """
            INSERT INTO app_settings (key, value)
            VALUES (?, ?)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value
            """,
            (key, value),
        )
        conn.commit()
    finally:
        conn.close()


def get_admin_password_hash() -> str:
    """管理员登录密码哈希：数据库设置优先，环境变量兜底。

    改密码只写数据库，不用重启服务：网页、IMAP 与 SMTP 提交口每次登录都现查。
    数据库里没有改过密码时，用环境文件 MAIL_ADMIN_PASSWORD_HASH 的值。
    """
    stored = get_app_setting("admin_password_hash", "")
    if stored:
        return stored
    from app.config import ADMIN_PASSWORD_HASH

    return ADMIN_PASSWORD_HASH
