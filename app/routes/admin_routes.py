"""后台管理路由模块。"""

import html
import secrets
import requests

from flask import flash, jsonify, redirect, request, send_file, session, url_for

from app.repositories.settings_repo import set_app_setting
from app.services.smtp_service import get_smtp_config, send_email_via_smtp_config
from app.utils.decorators import admin_required, login_required
from app.utils.mail_utils import normalize_email_address


def register_admin_routes(app):
    @app.route("/admin")
    @login_required
    @admin_required
    def admin_view():
        from app.routes.mail_routes import base_view_logic

        return base_view_logic(is_admin_view=True)

    @app.route("/admin/domains")
    @login_required
    @admin_required
    def admin_domains():
        from app.routes.mail_routes import base_view_logic
        return base_view_logic(is_admin_view=True, nav_mode="domains")

    @app.route("/admin/system")
    @login_required
    @admin_required
    def admin_system():
        from app.routes.mail_routes import base_view_logic
        return base_view_logic(is_admin_view=True, nav_mode="system")

    @app.route("/delete_selected_emails", methods=["POST"])
    @login_required
    @admin_required
    def delete_selected_emails():
        from app.repositories.db import get_db_conn

        selected_ids = request.form.getlist("selected_ids")
        if selected_ids:
            conn = get_db_conn()
            try:
                placeholders = ",".join("?" for _ in selected_ids)
                query = f"UPDATE received_emails SET is_deleted = 1, deleted_at = CURRENT_TIMESTAMP WHERE id IN ({placeholders})"
                conn.execute(query, selected_ids)
                conn.commit()
                flash(f"已移动 {len(selected_ids)} 封邮件到回收站", "success")
            finally:
                conn.close()
        return redirect(request.referrer or url_for("admin_view"))

    @app.route("/mark_read_selected_emails", methods=["POST"])
    @login_required
    @admin_required
    def mark_read_selected_emails():
        from app.repositories.db import get_db_conn

        selected_ids = request.form.getlist("selected_ids")
        if selected_ids:
            conn = get_db_conn()
            try:
                placeholders = ",".join("?" for _ in selected_ids)
                unread_count = conn.execute(
                    f"SELECT COUNT(*) FROM received_emails WHERE id IN ({placeholders}) AND ifnull(is_read, 0) = 0 AND ifnull(is_deleted, 0) = 0",
                    selected_ids,
                ).fetchone()[0]
                conn.execute(
                    f"UPDATE received_emails SET is_read = 1 WHERE id IN ({placeholders}) AND ifnull(is_deleted, 0) = 0",
                    selected_ids,
                )
                conn.commit()
                flash(f"已将 {unread_count} 封未读邮件标为已读", "success")
            finally:
                conn.close()
        return redirect(request.referrer or url_for("admin_view"))

    @app.route("/delete_email/<int:email_id>", methods=["POST"])
    @login_required
    def delete_single_email(email_id):
        from app.repositories.db import get_db_conn

        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            row = conn.execute("SELECT * FROM received_emails WHERE id = ?", (email_id,)).fetchone()
            if not row:
                flash("邮件不存在", "error")
                return redirect(request.referrer or url_for("admin_view" if is_admin_view else "view_emails"))
            if not is_admin_view and row["recipient"] != session.get("user_email"):
                flash("无权删除该邮件", "error")
                return redirect(url_for("view_emails"))
            conn.execute("UPDATE received_emails SET is_deleted = 1, deleted_at = CURRENT_TIMESTAMP WHERE id = ?", (email_id,))
            conn.commit()
            flash("邮件已移动到回收站", "success")
            return redirect(url_for("admin_view" if is_admin_view else "view_emails"))
        finally:
            conn.close()

    @app.route("/delete_all_emails", methods=["POST"])
    @login_required
    @admin_required
    def delete_all_emails():
        from app.repositories.db import get_db_conn

        conn = get_db_conn()
        try:
            conn.execute("UPDATE received_emails SET is_deleted = 1, deleted_at = CURRENT_TIMESTAMP WHERE ifnull(is_deleted, 0) = 0")
            conn.commit()
            flash("所有邮件已移动到回收站", "success")
        finally:
            conn.close()
        return redirect(url_for("admin_view"))

    @app.route("/restore_email/<int:email_id>", methods=["POST"])
    @login_required
    def restore_email(email_id):
        from app.repositories.db import get_db_conn

        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            row = conn.execute("SELECT * FROM received_emails WHERE id = ?", (email_id,)).fetchone()
            if not row or not row["is_deleted"]:
                flash("回收站邮件不存在", "error")
                return redirect(url_for("view_trash"))
            if not is_admin_view and row["recipient"] != session.get("user_email"):
                flash("无权恢复该邮件", "error")
                return redirect(url_for("view_trash"))
            conn.execute("UPDATE received_emails SET is_deleted = 0, deleted_at = NULL WHERE id = ?", (email_id,))
            conn.commit()
            flash("邮件已恢复到收件箱", "success")
        finally:
            conn.close()
        return redirect(url_for("view_trash"))

    @app.route("/permanently_delete_email/<int:email_id>", methods=["POST"])
    @login_required
    def permanently_delete_email(email_id):
        from app.repositories.db import get_db_conn

        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            row = conn.execute("SELECT * FROM received_emails WHERE id = ?", (email_id,)).fetchone()
            if not row or not row["is_deleted"]:
                flash("回收站邮件不存在", "error")
                return redirect(url_for("view_trash"))
            if not is_admin_view and row["recipient"] != session.get("user_email"):
                flash("无权彻底删除该邮件", "error")
                return redirect(url_for("view_trash"))
            conn.execute("DELETE FROM received_email_attachments WHERE email_id = ?", (email_id,))
            conn.execute("DELETE FROM received_emails WHERE id = ?", (email_id,))
            conn.commit()
            flash("邮件已彻底删除", "success")
        finally:
            conn.close()
        return redirect(url_for("view_trash"))

    @app.route("/restore_selected_emails", methods=["POST"])
    @login_required
    def restore_selected_emails():
        from app.repositories.db import get_db_conn

        selected_ids = request.form.getlist("selected_ids")
        if not selected_ids:
            flash("请先选择要恢复的邮件", "error")
            return redirect(url_for("view_trash"))
        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            if is_admin_view:
                placeholders = ",".join("?" for _ in selected_ids)
                conn.execute(
                    f"UPDATE received_emails SET is_deleted = 0, deleted_at = NULL WHERE ifnull(is_deleted, 0) = 1 AND id IN ({placeholders})",
                    selected_ids,
                )
            else:
                placeholders = ",".join("?" for _ in selected_ids)
                conn.execute(
                    f"UPDATE received_emails SET is_deleted = 0, deleted_at = NULL WHERE ifnull(is_deleted, 0) = 1 AND recipient = ? AND id IN ({placeholders})",
                    [session.get("user_email")] + selected_ids,
                )
            conn.commit()
            flash(f"已恢复 {len(selected_ids)} 封邮件", "success")
        finally:
            conn.close()
        return redirect(url_for("view_trash"))

    @app.route("/permanently_delete_selected_emails", methods=["POST"])
    @login_required
    def permanently_delete_selected_emails():
        from app.repositories.db import get_db_conn

        selected_ids = request.form.getlist("selected_ids")
        if not selected_ids:
            flash("请先选择要彻底删除的邮件", "error")
            return redirect(url_for("view_trash"))
        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            placeholders = ",".join("?" for _ in selected_ids)
            if is_admin_view:
                conn.execute(
                    f"DELETE FROM received_email_attachments WHERE email_id IN ({placeholders}) AND email_id IN (SELECT id FROM received_emails WHERE ifnull(is_deleted, 0) = 1 AND id IN ({placeholders}))",
                    selected_ids + selected_ids,
                )
                conn.execute(
                    f"DELETE FROM received_emails WHERE ifnull(is_deleted, 0) = 1 AND id IN ({placeholders})",
                    selected_ids,
                )
            else:
                conn.execute(
                    f"DELETE FROM received_email_attachments WHERE email_id IN (SELECT id FROM received_emails WHERE ifnull(is_deleted, 0) = 1 AND recipient = ? AND id IN ({placeholders}))",
                    [session.get("user_email")] + selected_ids,
                )
                conn.execute(
                    f"DELETE FROM received_emails WHERE ifnull(is_deleted, 0) = 1 AND recipient = ? AND id IN ({placeholders})",
                    [session.get("user_email")] + selected_ids,
                )
            conn.commit()
            flash(f"已彻底删除 {len(selected_ids)} 封邮件", "success")
        finally:
            conn.close()
        return redirect(url_for("view_trash"))

    @app.route("/empty_trash", methods=["POST"])
    @login_required
    def empty_trash():
        from app.repositories.db import get_db_conn

        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            if is_admin_view:
                conn.execute("DELETE FROM received_email_attachments WHERE email_id IN (SELECT id FROM received_emails WHERE ifnull(is_deleted, 0) = 1)")
                conn.execute("DELETE FROM received_emails WHERE ifnull(is_deleted, 0) = 1")
            else:
                conn.execute(
                    "DELETE FROM received_email_attachments WHERE email_id IN (SELECT id FROM received_emails WHERE ifnull(is_deleted, 0) = 1 AND recipient = ?)",
                    (session.get("user_email"),),
                )
                conn.execute(
                    "DELETE FROM received_emails WHERE ifnull(is_deleted, 0) = 1 AND recipient = ?",
                    (session.get("user_email"),),
                )
            conn.commit()
            flash("回收站已清空", "success")
        finally:
            conn.close()
        return redirect(url_for("view_trash"))

    @app.route("/download_attachment/<int:attachment_id>")
    @login_required
    def download_attachment(attachment_id):
        from io import BytesIO
        from app.repositories.db import get_db_conn

        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            row = conn.execute(
                """
                SELECT a.id, a.filename, a.content_type, a.content, e.recipient, ifnull(e.is_deleted, 0) AS is_deleted
                FROM received_email_attachments a
                JOIN received_emails e ON e.id = a.email_id
                WHERE a.id = ?
                """,
                (attachment_id,),
            ).fetchone()
        finally:
            conn.close()
        if not row or row["is_deleted"]:
            flash("附件不存在", "error")
            return redirect(request.referrer or url_for("view_emails"))
        if not is_admin_view and row["recipient"] != session.get("user_email"):
            flash("无权下载该附件", "error")
            return redirect(request.referrer or url_for("view_emails"))
        return send_file(
            BytesIO(row["content"] or b""),
            mimetype=row["content_type"] or "application/octet-stream",
            as_attachment=True,
            download_name=row["filename"] or "attachment",
        )

    @app.route("/toggle_star/<int:email_id>", methods=["POST"])
    @login_required
    def toggle_star(email_id):
        from app.repositories.db import get_db_conn

        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            row = conn.execute("SELECT recipient, ifnull(is_deleted, 0) AS is_deleted, ifnull(is_starred, 0) AS is_starred FROM received_emails WHERE id = ?", (email_id,)).fetchone()
            if not row or row["is_deleted"]:
                flash("邮件不存在", "error")
                return redirect(request.referrer or url_for("view_emails"))
            if not is_admin_view and row["recipient"] != session.get("user_email"):
                flash("无权修改该邮件", "error")
                return redirect(request.referrer or url_for("view_emails"))
            new_value = 0 if row["is_starred"] else 1
            conn.execute("UPDATE received_emails SET is_starred = ? WHERE id = ?", (new_value, email_id))
            conn.commit()
            flash("已更新星标状态", "success")
        finally:
            conn.close()
        return redirect(request.referrer or url_for("view_emails"))

    @app.route("/toggle_important/<int:email_id>", methods=["POST"])
    @login_required
    def toggle_important(email_id):
        from app.repositories.db import get_db_conn

        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            row = conn.execute("SELECT recipient, ifnull(is_deleted, 0) AS is_deleted, ifnull(is_important, 0) AS is_important FROM received_emails WHERE id = ?", (email_id,)).fetchone()
            if not row or row["is_deleted"]:
                flash("邮件不存在", "error")
                return redirect(request.referrer or url_for("view_emails"))
            if not is_admin_view and row["recipient"] != session.get("user_email"):
                flash("无权修改该邮件", "error")
                return redirect(request.referrer or url_for("view_emails"))
            new_value = 0 if row["is_important"] else 1
            conn.execute("UPDATE received_emails SET is_important = ? WHERE id = ?", (new_value, email_id))
            conn.commit()
            flash("已更新重要状态", "success")
        finally:
            conn.close()
        return redirect(request.referrer or url_for("view_emails"))

    @app.route("/bulk_toggle_star", methods=["POST"])
    @login_required
    def bulk_toggle_star():
        from app.repositories.db import get_db_conn

        selected_ids = request.form.getlist("selected_ids")
        if not selected_ids:
            flash("请先选择邮件", "error")
            return redirect(request.referrer or url_for("view_emails"))
        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            placeholders = ",".join("?" for _ in selected_ids)
            if is_admin_view:
                rows = conn.execute(
                    f"SELECT id, ifnull(is_starred, 0) AS is_starred FROM received_emails WHERE ifnull(is_deleted, 0) = 0 AND id IN ({placeholders})",
                    selected_ids,
                ).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT id, ifnull(is_starred, 0) AS is_starred FROM received_emails WHERE ifnull(is_deleted, 0) = 0 AND recipient = ? AND id IN ({placeholders})",
                    [session.get("user_email")] + selected_ids,
                ).fetchall()
            for row in rows:
                conn.execute("UPDATE received_emails SET is_starred = ? WHERE id = ?", (0 if row["is_starred"] else 1, row["id"]))
            conn.commit()
            flash(f"已批量更新 {len(rows)} 封邮件的星标状态", "success")
        finally:
            conn.close()
        return redirect(request.referrer or url_for("view_emails"))

    @app.route("/bulk_toggle_important", methods=["POST"])
    @login_required
    def bulk_toggle_important():
        from app.repositories.db import get_db_conn

        selected_ids = request.form.getlist("selected_ids")
        if not selected_ids:
            flash("请先选择邮件", "error")
            return redirect(request.referrer or url_for("view_emails"))
        is_admin_view = bool(session.get("is_admin"))
        conn = get_db_conn()
        try:
            placeholders = ",".join("?" for _ in selected_ids)
            if is_admin_view:
                rows = conn.execute(
                    f"SELECT id, ifnull(is_important, 0) AS is_important FROM received_emails WHERE ifnull(is_deleted, 0) = 0 AND id IN ({placeholders})",
                    selected_ids,
                ).fetchall()
            else:
                rows = conn.execute(
                    f"SELECT id, ifnull(is_important, 0) AS is_important FROM received_emails WHERE ifnull(is_deleted, 0) = 0 AND recipient = ? AND id IN ({placeholders})",
                    [session.get("user_email")] + selected_ids,
                ).fetchall()
            for row in rows:
                conn.execute("UPDATE received_emails SET is_important = ? WHERE id = ?", (0 if row["is_important"] else 1, row["id"]))
            conn.commit()
            flash(f"已批量更新 {len(rows)} 封邮件的重要状态", "success")
        finally:
            conn.close()
        return redirect(request.referrer or url_for("view_emails"))

    @app.route("/manage_domains", methods=["POST"])
    @login_required
    @admin_required
    def manage_domains():
        from app.repositories.mail_repo import add_managed_domain, delete_managed_domain, set_primary_domain, set_primary_domain_mode, toggle_domain_active

        action = request.form.get("action", "").strip()
        try:
            if action == "add":
                add_managed_domain(request.form.get("domain", ""), request.form.get("is_wildcard") in ("1", "on", "true"))
                flash("域名添加成功", "success")
            elif action == "delete":
                delete_managed_domain(int(request.form.get("domain_id", "0") or 0))
                flash("域名已删除", "success")
            elif action == "set_primary":
                set_primary_domain(int(request.form.get("domain_id", "0") or 0))
                flash("主域名设置成功", "success")
            elif action == "set_primary_with_mode":
                domain_id = int(request.form.get("domain_id", "0") or 0)
                plus_alias_enabled = request.form.get("plus_alias_enabled") in ("1", "on", "true")
                plus_alias_base_email = request.form.get("plus_alias_base_email", "")
                plus_alias_provider = ""
                if plus_alias_enabled:
                    normalized_base_email = normalize_email_address(plus_alias_base_email)
                    if "@" in normalized_base_email:
                        plus_alias_provider = normalized_base_email.rsplit("@", 1)[1].strip().lower()
                set_primary_domain_mode(domain_id, plus_alias_provider, plus_alias_base_email)
                if plus_alias_provider in ("gmail.com", "outlook.com"):
                    flash("主域名及 Gmail/Outlook 模式设置成功", "success")
                else:
                    flash("主域名设置成功", "success")
            elif action == "toggle_active":
                toggle_domain_active(int(request.form.get("domain_id", "0") or 0))
                flash("域名状态已更新", "success")
            else:
                flash("未知操作", "error")
        except ValueError as e:
            flash(str(e), "error")
        except Exception as e:
            app.logger.error(f"管理域名失败: {e}")
            flash(f"操作失败: {e}", "error")
        return redirect(url_for("admin_domains"))

    @app.route("/manage_mail_api", methods=["POST"])
    @login_required
    @admin_required
    def manage_mail_api():
        action = (request.form.get("action") or "generate").strip()
        if action == "generate":
            set_app_setting("mail_api_key", secrets.token_urlsafe(32))
            set_app_setting("mail_api_enabled", "1")
            flash("邮箱生成 API 密钥已生成；旧密钥立即失效", "success")
        elif action == "toggle":
            enabled = request.form.get("enabled") in ("1", "on", "true")
            set_app_setting("mail_api_enabled", "1" if enabled else "0")
            flash("邮箱生成 API 已启用" if enabled else "邮箱生成 API 已停用", "success")
        else:
            flash("未知操作", "error")
        return redirect(url_for("admin_domains"))

    @app.route("/manage_smtp_settings", methods=["POST"])
    @login_required
    @admin_required
    def manage_smtp_settings():
        send_mode = request.form.get("send_mode")
        default_sender = (request.form.get("default_sender") or "").strip()
        
        if not default_sender:
            flash("默认发件邮箱不能为空", "error")
            return redirect(url_for("admin_system"))
            
        try:
            if send_mode == "resend":
                resend_token = request.form.get("resend_token") or ""
                if resend_token.strip():
                    set_app_setting("resend_token", resend_token)
            else:
                smtp_server = (request.form.get("smtp_server") or "").strip()
                smtp_port = (request.form.get("smtp_port") or "").strip()
                smtp_username = (request.form.get("smtp_username") or "").strip()
                smtp_password = request.form.get("smtp_password") or ""
                
                if not smtp_server:
                    flash("SMTP Server 不能为空", "error")
                    return redirect(url_for("admin_system"))
                if not smtp_port:
                    flash("SMTP Port 不能为空", "error")
                    return redirect(url_for("admin_system"))
                try:
                    port_int = int(smtp_port)
                    if port_int <= 0 or port_int > 65535:
                        raise ValueError()
                except Exception:
                    flash("SMTP Port 格式不正确", "error")
                    return redirect(url_for("admin_system"))
                    
                set_app_setting("smtp_server", smtp_server)
                set_app_setting("smtp_port", str(port_int))
                set_app_setting("smtp_username", smtp_username)
                if smtp_password.strip():
                    set_app_setting("smtp_password", smtp_password)

                set_app_setting("resend_token", "") # Clear it to ensure SMTP is used

            set_app_setting("default_sender", default_sender)
            set_app_setting("send_mode", send_mode)
            
            auto_refresh_interval = (request.form.get("auto_refresh_interval") or "0").strip()
            set_app_setting("auto_refresh_interval", auto_refresh_interval)

            if request.headers.get("X-Requested-With") == "XMLHttpRequest":
                from flask import jsonify
                return jsonify({"status": "success", "message": "设置已保存"})

            flash("发信配置已保存并立即生效", "success")
        except Exception as e:
            app.logger.error(f"保存发信配置失败: {e}")
            if request.headers.get("X-Requested-With") == "XMLHttpRequest":
                from flask import jsonify
                return jsonify({"status": "error", "message": f"保存失败: {e}"})
            flash(f"保存发信配置失败: {e}", "error")
            
        if request.headers.get("X-Requested-With") == "XMLHttpRequest":
            from flask import jsonify
            return jsonify({"status": "error", "message": "未知错误"})
        return redirect(url_for("admin_system"))

    @app.route("/send_test_smtp_email", methods=["POST"])
    @login_required
    @admin_required
    def send_test_smtp_email():
        test_recipient = normalize_email_address(request.form.get("test_recipient", ""))
        cfg = get_smtp_config()
        if not test_recipient:
            test_recipient = cfg.get("default_sender")
        if not test_recipient or "@" not in test_recipient:
            flash("无法获取测试收件人(请检查默认发件邮箱)", "error")
            return redirect(url_for("admin_system"))
        if (not cfg.get("password") and not cfg.get("resend_token")) or not cfg.get("default_sender"):
            flash("请先完成发信配置后再发送测试邮件", "error")
            return redirect(url_for("admin_system"))
        subject = "测试邮件"
        text_body = "这是一封测试邮件。\n\n" f"发信模式：{cfg.get('send_mode', 'smtp')}\n" f"默认发件人：{cfg.get('default_sender')}\n" "如果你收到这封邮件，说明当前发信配置可用。"
        import html
        html_body = f"""
    <div style="font-family:Arial,sans-serif;line-height:1.8;color:#111827;">
        <h2 style="margin:0 0 12px;">测试邮件</h2>
        <p>这是一封测试邮件。</p>
        <p><strong>发信模式：</strong>{html.escape(str(cfg.get('send_mode', 'smtp')))}</p>
        <p><strong>默认发件人：</strong>{html.escape(str(cfg.get('default_sender')))}</p>
        <p>如果你收到这封邮件，说明当前发信配置可用。</p>
    </div>
    """
        success, message = send_email_via_smtp_config(test_recipient, subject, text_body, html_body, cfg)
        flash(message, "success" if success else "error")
        return redirect(url_for("admin_system"))

    @app.route("/manage_spam_rules", methods=["POST"])
    @login_required
    @admin_required
    def manage_spam_rules():
        from app.services.spam_filter_service import add_spam_rule, delete_spam_rule

        action = request.form.get("action")
        is_ajax = request.headers.get("X-Requested-With") == "XMLHttpRequest"

        try:
            if action == "add":
                rule_type = (request.form.get("rule_type") or "").strip()
                rule_value = (request.form.get("rule_value") or "").strip()
                if not rule_type or not rule_value:
                    raise ValueError("规则类型和规则值不能为空")
                add_spam_rule(rule_type, rule_value)
                if is_ajax:
                    return jsonify({"success": True, "message": "规则已添加"})
                flash("反垃圾规则已添加", "success")

            elif action == "delete":
                rule_id = request.form.get("rule_id", type=int)
                if rule_id:
                    delete_spam_rule(rule_id)
                if is_ajax:
                    return jsonify({"success": True, "message": "规则已删除"})
                flash("反垃圾规则已删除", "success")

            else:
                raise ValueError("未知的操作类型")

        except ValueError as e:
            if is_ajax:
                return jsonify({"success": False, "message": str(e)}), 400
            flash(str(e), "error")
        except Exception as e:
            app.logger.error(f"反垃圾规则操作失败: {e}")
            if is_ajax:
                return jsonify({"success": False, "message": f"操作失败: {e}"}), 500
            flash(f"操作失败: {e}", "error")

        return redirect(url_for("admin_system"))

    @app.route("/manage_system_settings", methods=["POST"])
    @login_required
    @admin_required
    def manage_system_settings():
        action = request.form.get("action")
        try:
            if action == "tg":
                tg_bot_token = (request.form.get("tg_bot_token") or "").strip()
                tg_chat_id = (request.form.get("tg_chat_id") or "").strip()
                tg_sender_format = (request.form.get("tg_sender_format") or "name").strip()
                tg_recipient_format = (request.form.get("tg_recipient_display") or "show").strip()
                tg_enabled = "1" if request.form.get("tg_enabled") == "on" else "0"
                if tg_bot_token:
                    set_app_setting("tg_bot_token", tg_bot_token)
                set_app_setting("tg_chat_id", tg_chat_id)
                set_app_setting("tg_sender_format", tg_sender_format)
                set_app_setting("tg_recipient_format", tg_recipient_format)
                set_app_setting("tg_enabled", tg_enabled)
                flash("Telegram 通知配置已保存", "success")
            elif action == "refresh":
                auto_refresh_interval = (request.form.get("auto_refresh_interval") or "0").strip()
                set_app_setting("auto_refresh_interval", auto_refresh_interval)
                flash("收件箱自动刷新配置已保存", "success")
            elif action == "translate":
                translate_key = (request.form.get("translate_key") or "").strip()
                translate_region = (request.form.get("translate_region") or "").strip()
                translate_endpoint = (request.form.get("translate_endpoint") or "").strip()
                translate_enabled = "1" if request.form.get("translate_enabled") == "on" else "0"
                if translate_key:
                    set_app_setting("translate_key", translate_key)
                set_app_setting("translate_region", translate_region)
                set_app_setting("translate_endpoint", translate_endpoint)
                set_app_setting("translate_enabled", translate_enabled)
                flash("邮件翻译配置已保存", "success")
            elif action == "password":
                from werkzeug.security import check_password_hash, generate_password_hash

                from app.repositories.settings_repo import get_admin_password_hash

                current_password = request.form.get("current_password") or ""
                new_password = request.form.get("new_password") or ""
                confirm_password = request.form.get("confirm_password") or ""
                if not check_password_hash(get_admin_password_hash(), current_password):
                    flash("当前密码不正确", "error")
                elif len(new_password) < 8:
                    flash("新密码至少 8 位", "error")
                elif new_password != confirm_password:
                    flash("两次输入的新密码不一致", "error")
                else:
                    set_app_setting("admin_password_hash", generate_password_hash(new_password))
                    session.clear()
                    return redirect(url_for("login", password_changed="1"))
            else:
                flash("未知的操作类型", "error")
        except Exception as e:
            app.logger.error(f"保存系统配置失败: {e}")
            flash(f"保存系统配置失败: {e}", "error")
        return redirect(url_for("admin_system"))

    @app.route("/send_test_tg_message", methods=["POST"])
    @login_required
    @admin_required
    def send_test_tg_message():
        from app.repositories.settings_repo import get_app_setting
        import requests

        tg_bot_token = get_app_setting("tg_bot_token", "").strip()
        tg_chat_id = get_app_setting("tg_chat_id", "").strip()

        if not tg_bot_token or not tg_chat_id:
            flash("请先填写并保存 Telegram Bot Token 和 Chat ID", "error")
            return redirect(url_for("admin_system"))

        url = f"https://api.telegram.org/bot{tg_bot_token}/sendMessage"
        payload = {
            "chat_id": tg_chat_id,
            "text": "这是一条测试消息。如果您收到此消息，说明 Telegram 推送配置正确！🎉"
        }
        
        try:
            response = requests.post(url, json=payload, timeout=10)
            if response.status_code == 200:
                flash("测试消息发送成功！请检查您的 Telegram。", "success")
            else:
                flash(f"测试消息发送失败: {response.text}", "error")
        except Exception as e:
            flash(f"请求失败: {e}", "error")
            
        return redirect(url_for("admin_system"))


    @app.route("/send_test_translation", methods=["POST"])
    @login_required
    @admin_required
    def send_test_translation():
        from app.services.translation_service import TranslationError, translate_text

        try:
            translated, _detected = translate_text(
                "Hello, this is a test. If you can read this in Chinese, the translation setup works."
            )
            flash(f"测试翻译成功：{translated}", "success")
        except TranslationError as e:
            flash(f"测试翻译失败：{e}", "error")
        except Exception as e:
            app.logger.error(f"测试翻译失败: {e}")
            flash(f"测试翻译失败：{e}", "error")
        return redirect(url_for("admin_system"))


__all__ = ["register_admin_routes"]
