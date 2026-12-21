import os
from datetime import datetime, timezone
from flask import Flask, redirect, url_for, render_template, flash, request, g, jsonify
from flask_login import current_user, logout_user, login_required
from flask_wtf.csrf import CSRFProtect, CSRFError
from config import Config
from database import get_db, init_db_indexes, check_mongo_connection
from auth import login_manager
from services.session_service import validate_active_session, invalidate_current_session
from services.audit_service import log_audit_event

# Initialize CSRF Protection
csrf = CSRFProtect()

def create_app(config_class=Config):
    """Application factory for the University Management System."""
    app = Flask(__name__)
    app.config.from_object(config_class)

    # Initialize extensions
    csrf.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    login_manager.login_message = "Please log in to access the system."
    login_manager.login_message_category = "info"

    # Verify MongoDB connectivity and initialize indexes
    with app.app_context():
        is_connected, msg = check_mongo_connection()
        if is_connected:
            try:
                db = get_db()
                init_db_indexes(db)
                print(f"[INFO] Successfully connected to MongoDB: '{app.config['DATABASE_NAME']}'. Indexes verified.")
            except Exception as e:
                print(f"[WARNING] Database connected, but index setup had an issue: {e}")
        else:
            print("\n" + "!" * 75)
            print("[CRITICAL] Local MongoDB Community Server is not responding!")
            print(f"Connection URI: {app.config['MONGO_URI']}")
            print("To start MongoDB on Windows:")
            print("  1. Press Win + R, type 'services.msc', find 'MongoDB Server', and click 'Start'")
            print("  2. Or run in Admin PowerShell: Start-Service MongoDB")
            print("!" * 75 + "\n")

    # Register Blueprints
    from routes.auth_routes import auth_bp
    from routes.super_admin import super_admin_bp
    from routes.department_admin import department_admin_bp
    from routes.hod_routes import hod_bp
    from routes.application_routes import application_bp
    from routes.news_routes import news_bp
    from routes.official_notification_routes import official_notifications_bp
    from routes.faculty_routes import faculty_bp
    from routes.staff_routes import staff_bp
    from routes.student_routes import student_bp

    app.register_blueprint(auth_bp)
    app.register_blueprint(super_admin_bp)
    app.register_blueprint(department_admin_bp)
    app.register_blueprint(hod_bp)
    app.register_blueprint(application_bp)
    app.register_blueprint(news_bp)
    app.register_blueprint(official_notifications_bp)
    app.register_blueprint(faculty_bp)
    app.register_blueprint(staff_bp)
    app.register_blueprint(student_bp)

    @app.before_request
    def enforce_session_security():
        """
        Backend validation for authenticated sessions:
        - Checks server-side session token validity, idle timeout, and absolute lifetime
        - Checks active account & department status
        - Clears expired/invalid sessions cleanly without trusting frontend JS timers
        """
        g.session_remaining_seconds = None
        if request.endpoint == "static" or request.path.startswith("/static/"):
            return None
        if request.endpoint in ("auth.login", "auth.logout", "auth.initial_setup", "auth.access_denied", "index"):
            return None

        if current_user.is_authenticated:
            # Verify user and department remain active
            if not current_user.is_active:
                invalidate_current_session("account_inactive")
                logout_user()
                flash("Your account has been deactivated. Please contact the administrator.", "danger")
                return redirect(url_for("auth.login"))

            if current_user.role != "super_admin":
                dept = current_user.get_department()
                if not dept or not dept.get("is_active", True):
                    invalidate_current_session("department_inactive")
                    logout_user()
                    flash("Your department is currently inactive.", "danger")
                    return redirect(url_for("auth.login"))

            ok, reason, remaining = validate_active_session(current_user)
            if not ok:
                user_snap = current_user
                log_audit_event(
                    action="session_expired",
                    resource_type="auth",
                    resource_id=str(user_snap.id),
                    user=user_snap,
                    remarks=reason or "Session expired"
                )
                invalidate_current_session("expired")
                logout_user()
                is_api = (
                    "/api/" in request.path
                    or request.headers.get("X-Requested-With") == "XMLHttpRequest"
                )
                if is_api:
                    return jsonify({"error": reason or "Session expired.", "login_required": True}), 401
                flash(reason or "Your session has expired. Please log in again.", "warning")
                return redirect(url_for("auth.login"))

            g.session_remaining_seconds = remaining

    @app.after_request
    def add_security_headers(response):
        """Applies defense-in-depth HTTP security & cache-control headers."""
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=(), camera=()")
        if request.endpoint != "static":
            if current_user.is_authenticated or request.endpoint in ("auth.login", "auth.logout", "auth.initial_setup", "auth.change_password"):
                response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
                response.headers["Pragma"] = "no-cache"
                response.headers["Expires"] = "0"
        return response

    # Root route
    @app.route("/")
    def index():
        from routes.auth_routes import redirect_to_role_dashboard
        from create_super_admin import is_initial_setup_allowed
        if current_user.is_authenticated:
            return redirect_to_role_dashboard(current_user.role)
        return render_template("landing.html", needs_initial_setup=is_initial_setup_allowed())

    # Dynamic Designations API endpoint
    @app.route("/api/designations")
    @login_required
    def api_designations():
        from services.designation_service import get_designations_for_category, get_all_designations_map
        category = request.args.get("category")
        dept_id = request.args.get("dept_id") or request.args.get("department_id")
        if not dept_id and current_user.is_authenticated and hasattr(current_user, "department_id"):
            dept_id = current_user.department_id
        if category:
            desigs = get_designations_for_category(category, dept_id)
            return jsonify({"success": True, "category": category, "designations": desigs})
        return jsonify({"success": True, "designations_map": get_all_designations_map(dept_id)})

    # Jinja globals and Context Processor
    def url_for_page(page_num, page_size=None):
        """Builds current endpoint URL preserving active query filters while changing page/page_size."""
        args = request.args.to_dict(flat=False)
        args["page"] = [str(page_num)]
        if page_size is not None:
            args["page_size"] = [str(page_size)]
        view_args = dict(request.view_args or {})
        flat_args = {k: (v[0] if len(v) == 1 else v) for k, v in args.items()}
        view_args.update(flat_args)
        return url_for(request.endpoint, **view_args)

    app.jinja_env.globals.update(str=str, int=int, len=len, bool=bool, url_for_page=url_for_page)

    # Global Template Context Processor
    @app.context_processor
    def inject_global_data():
        can_create_off_notif = False
        if current_user.is_authenticated:
            try:
                from services.official_notification_service import can_user_create_official_notification
                can_create_off_notif, _ = can_user_create_official_notification(current_user)
            except Exception:
                can_create_off_notif = False
        return {
            "str": str,
            "int": int,
            "len": len,
            "bool": bool,
            "current_year": datetime.now(timezone.utc).year,
            "app_title": "File Management And Tracking System",
            "session_remaining_seconds": getattr(g, "session_remaining_seconds", None),
            "can_create_official_notifications": can_create_off_notif
        }

    # Custom Error Handlers
    @app.errorhandler(CSRFError)
    def handle_csrf_error(e):
        flash("Your session or form security token has expired. Please try again.", "warning")
        return redirect(url_for("auth.login"))

    @app.errorhandler(403)
    def handle_forbidden(e):
        return render_template("access_denied.html", error_message=getattr(e, "description", None)), 403

    @app.errorhandler(404)
    def handle_not_found(e):
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def handle_payload_too_large(e):
        flash("Uploaded file(s) exceed the maximum allowed total upload size.", "danger")
        return redirect(request.referrer or url_for("index"))

    @app.errorhandler(429)
    def handle_rate_limit(e):
        return render_template("access_denied.html", error_message="Too many requests. Please wait and try again."), 429

    @app.errorhandler(500)
    def handle_server_error(e):
        return render_template("errors/500.html"), 500

    return app

app = create_app()

if __name__ == "__main__":
    # use_reloader=False prevents Windows socket teardown OSError [WinError 10038] during reload cycles
    app.run(host="127.0.0.1", port=5000, debug=Config.FLASK_DEBUG, use_reloader=False)

