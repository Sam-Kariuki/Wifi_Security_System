"""WSGI deployment entry point."""

from app import app
from server_setup import initialize_server

initialize_server()

application = app
