"""认证服务模块。"""

from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from flask import flash, redirect, render_template_string, request, session, url_for
from werkzeug.security import check_password_hash

from app.config import ADMIN_USERNAME, SYSTEM_TITLE
from app.repositories.settings_repo import get_admin_password_hash
from app.ui.html_pages import LOGIN_PAGE_TEMPLATE


def sanitize_next_url(next_url: str) -> str:
    if not next_url:
        return ""
    parts = urlsplit(next_url)
    filtered_query = [
        (key, value)
        for key, value in parse_qsl(parts.query, keep_blank_values=True)
        if key not in {"show_domain_modal", "show_user_modal", "show_smtp_modal"}
    ]
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(filtered_query), parts.fragment))


def login_view():
    if request.method == "POST":
        email = request.form.get("email")
        password = request.form.get("password")

        next_url = sanitize_next_url(request.args.get("next") or "")

        # 单管理员模式：只认管理员账号，不再有普通用户登录。
        if email == ADMIN_USERNAME and check_password_hash(get_admin_password_hash(), password):
            session["user_email"], session["is_admin"] = ADMIN_USERNAME, True
            return redirect(next_url or url_for("admin_view"))
        else:
            flash("邮箱或密码错误", "error")
    elif request.args.get("password_changed") == "1":
        flash("登录密码已修改，请用新密码登录", "success")

    return render_template_string(LOGIN_PAGE_TEMPLATE, SYSTEM_TITLE=SYSTEM_TITLE)



def logout_view():
    session.clear()
    return redirect(url_for("login"))
