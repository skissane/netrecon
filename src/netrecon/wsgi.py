"""WSGI config for netrecon: exposes the WSGI callable as ``application``."""

import os

from django.core.wsgi import get_wsgi_application

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "netrecon.settings")
# As in manage.py: keep SQLite's -wal and -shm files group-writable.
os.umask(0o007)

application = get_wsgi_application()
