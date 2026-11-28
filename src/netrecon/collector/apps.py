from django.apps import AppConfig


class CollectorConfig(AppConfig):
    """The long-running collector: schedules the discovery sources and feeds
    what they find into the inventory."""

    name = "netrecon.collector"
