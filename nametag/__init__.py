# NameTag · Created by rhshourav
"""NameTag, the Client Name Manager."""
__version__ = "0.1.0"


def create_app(config_path=None, overrides=None):
    from flask import Flask

    from . import db, web
    from .config import load_config

    cfg = load_config(config_path, overrides)
    conn = db.connect(cfg.db_path)
    try:
        db.migrate(conn)
    finally:
        conn.close()
    app = Flask(__name__)
    web.init_app(app, cfg)
    return app
