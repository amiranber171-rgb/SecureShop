"""SecureShop application factory, blueprint registration, template globals, and error handlers."""

from datetime import datetime, timezone
import os

from flask import Flask, g, render_template, session

import database
import security
from routes_admin import admin_bp
from routes_auth import auth_bp
from routes_shop import shop_bp


CATEGORY_IMAGES = {
    "Audio": "cat-audio.svg",
    "Accessories": "cat-accessories.svg",
    "Workspace": "cat-workspace.svg",
}


def category_image(category: str) -> str:
    """Return local fallback category SVG filename."""
    return CATEGORY_IMAGES.get(category, "cat-default.svg")


def product_image_path(product) -> str:
    """Return safe static path for a product's unique SVG or its category fallback."""
    image_name = product["image"] if "image" in product.keys() else ""
    if image_name and image_name in security.list_allowed_product_images():
        return f"img/products/{image_name}"
    return f"img/{category_image(product['category'])}"


def format_timestamp(unix_ts: int) -> str:
    """Format a UTC Unix timestamp cleanly for order history display."""
    return datetime.fromtimestamp(int(unix_ts), tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def _register_error_handlers(app: Flask) -> None:
    """Attach safe, styled error pages that roll back any active DB transaction."""
    def _render_error(status_code: int, heading: str, message: str):
        conn = g.get("db")
        if conn is not None and conn.in_transaction:
            conn.execute("ROLLBACK")
        return render_template("errors/error.html", status_code=status_code, heading=heading, message=message), status_code

    @app.errorhandler(400)
    def handle_400(_err):
        return _render_error(400, "Bad Request", "Your request could not be processed. Please try again.")

    @app.errorhandler(403)
    def handle_403(_err):
        return _render_error(403, "Access Denied", "You do not have permission to view or perform this action.")

    @app.errorhandler(404)
    def handle_404(_err):
        return _render_error(404, "Page Not Found", "The page or product you requested could not be found.")

    @app.errorhandler(413)
    def handle_413(_err):
        return _render_error(413, "Request Too Large", "The submitted form payload exceeds the 64 KB limit.")

    @app.errorhandler(500)
    def handle_500(_err):
        return _render_error(500, "Server Error", "An unexpected error occurred. No changes were saved.")


def create_app(config: dict | None = None) -> Flask:
    """Create and configure the SecureShop Flask application."""
    app = Flask(__name__)
    dev_env = os.environ.get("SECURESHOP_ENV", "development").strip().lower()
    app.config.from_mapping(
        DATABASE=database.DEFAULT_DB_PATH,
        BASE_URL=os.environ.get("BASE_URL", "http://127.0.0.1:5000"),
        COOKIE_SECURE=security.configure_cookie_secure_from_env(),
        DEV_MODE=(dev_env == "development"),
        MAX_CONTENT_LENGTH=64 * 1024,
        DEBUG=False,
    )
    if config:
        app.config.update(config)

    # Replace Flask's default client-side cookie session with server-side SQLite sessions.
    app.session_interface = security.DbSessionInterface()
    database.ensure_database(app.config["DATABASE"])

    @app.teardown_appcontext
    def close_db(exception=None) -> None:
        conn = g.pop("db", None)
        if conn is not None:
            if exception is not None and conn.in_transaction:
                conn.execute("ROLLBACK")
            conn.close()

    app.jinja_env.globals["csrf_token"] = security.get_csrf_token
    app.jinja_env.globals["format_egp"] = security.format_egp
    app.jinja_env.globals["product_image_path"] = product_image_path
    app.jinja_env.globals["format_timestamp"] = format_timestamp

    @app.context_processor
    def inject_template_helpers() -> dict:
        cart = session.get("cart") or {}
        cart_count = sum(qty for qty in cart.values() if isinstance(qty, int) and qty > 0)
        return {"cart_count": cart_count}

    @app.before_request
    def central_guard():
        return security.enforce_access_guard(security.get_db)

    @app.after_request
    def add_headers(response):
        return security.apply_security_headers(response)

    app.register_blueprint(auth_bp)
    app.register_blueprint(shop_bp)
    app.register_blueprint(admin_bp)
    _register_error_handlers(app)
    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=False)
