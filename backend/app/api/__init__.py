import sys, os
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..")))

from routes.api import api_bp

__all__ = ["api_bp"]
