"""The REST API (issue #186), at ``/api/v1/``: read-only for now.

``main`` builds the Ninja API from each app's router; ``registry`` records, for
every model, its read schema or why it isn't exposed; ``pagination`` is the page
shape every list endpoint shares. Authentication (an API token or a superuser's
session) is in ``core/api_tokens.py``.
"""
