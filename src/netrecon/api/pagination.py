"""The page of results every list endpoint returns, and its query parameters.

Each list has a stable order, so a client can fetch it page by page with
``offset``. The shape is Ninja's own ``LimitOffsetPagination``'s.
"""

from ninja import Field, Schema

MAX_LIMIT = 1000
# The largest integer SQLite can bind, so a bigger offset is a 422 rather
# than an OverflowError.
MAX_OFFSET = 2**63 - 1


class PageParams(Schema):
    limit: int = Field(100, ge=1, le=MAX_LIMIT, description="How many items at most.")
    offset: int = Field(0, ge=0, le=MAX_OFFSET, description="How many items to skip.")


class Page[T](Schema):
    count: int = Field(description="How many items there are in all.")
    items: list[T]
