import os
import tempfile

# Fresh throwaway sqlite DB per test session, set before app import.
os.environ.setdefault("DATABASE_URL", "sqlite:///" + tempfile.mktemp(suffix=".db"))

from app import seed  # noqa: E402

seed()
