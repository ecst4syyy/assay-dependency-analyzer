"""Flask extension singletons, initialised in create_app()."""

import sqlite3

from flask_jwt_extended import JWTManager
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import LoginManager
from flask_migrate import Migrate
from flask_sqlalchemy import SQLAlchemy
from flask_talisman import Talisman
from flask_wtf import CSRFProtect
from sqlalchemy import event
from sqlalchemy.engine import Engine

db = SQLAlchemy()
migrate = Migrate()
login_manager = LoginManager()
jwt = JWTManager()
limiter = Limiter(key_func=get_remote_address)
csrf = CSRFProtect()
talisman = Talisman()


@event.listens_for(Engine, "connect")
def enforce_sqlite_foreign_keys(connection, _record):
    """SQLite ignores foreign keys, and so ON DELETE CASCADE, unless asked.
    Tests and local development should behave like MySQL here."""
    if isinstance(connection, sqlite3.Connection):
        connection.execute("PRAGMA foreign_keys=ON")
