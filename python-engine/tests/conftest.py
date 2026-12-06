import os
import sys
import tempfile

# Make `app` importable when running `pytest` from python-engine/.
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

# Never touch the real per-user token file during tests.
os.environ.setdefault("NETSHIELD_TOKEN_FILE", os.path.join(tempfile.mkdtemp(), "engine.token"))
