from django.apps import AppConfig


class InventoryConfig(AppConfig):
    """Devices, their interfaces (MACs), address sightings and facts, and the
    admin to view and name them."""

    name = "netrecon.inventory"
