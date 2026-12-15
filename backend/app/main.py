"""ASGI entry point:  uvicorn app.main:app --reload --port 8000   (run from the backend/ folder)."""
from .api import create_app

app = create_app()
