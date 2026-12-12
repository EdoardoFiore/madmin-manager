"""Shared setup: the backend package on sys.path and settings that never
touch the host (data under a temp dir, a throwaway SECRET_KEY). The database
URL is the PostgreSQL service of ci.yml; only tests/db connects to it."""
import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BACKEND = ROOT / "backend"
sys.path.insert(0, str(BACKEND))

os.environ.setdefault("SECRET_KEY", "test-secret-key-not-for-production-0123456789abcdef")
os.environ.setdefault("DATA_DIR", tempfile.mkdtemp(prefix="madmin-manager-test-"))
os.environ.setdefault("DATABASE_URL",
                      "postgresql+asyncpg://madmin_manager:madmin_manager@localhost:5432/madmin_manager_test")
