import django.db.models.deletion
from django.db import migrations, models


def populate_owners(apps, schema_editor):
    Device = apps.get_model("inventory", "Device")
    Owner = apps.get_model("inventory", "Owner")
    by_name = {}
    for pk, raw in Device.objects.exclude(owner="").values_list("pk", "owner"):
        name = raw.strip()
        if name:
            by_name.setdefault(name, []).append(pk)
    for name in sorted(by_name):
        owner_obj, _ = Owner.objects.get_or_create(name=name, defaults={"kind": "person"})
        Device.objects.filter(pk__in=by_name[name]).update(owner_fk=owner_obj)


def reverse_populate_owners(apps, schema_editor):
    Device = apps.get_model("inventory", "Device")
    for device in Device.objects.filter(owner_fk__isnull=False).select_related("owner_fk"):
        Device.objects.filter(pk=device.pk).update(owner=device.owner_fk.name)


class Migration(migrations.Migration):

    dependencies = [
        ("inventory", "0012_upgraderun"),
    ]

    operations = [
        migrations.CreateModel(
            name="Owner",
            fields=[
                ("id", models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name="ID")),
                ("name", models.CharField(max_length=200, unique=True)),
                (
                    "kind",
                    models.CharField(
                        choices=[("person", "Person"), ("room", "Room"), ("household", "Household")],
                        default="person",
                        max_length=20,
                    ),
                ),
                ("notes", models.TextField(blank=True)),
                (
                    "usual_people",
                    models.ManyToManyField(
                        blank=True,
                        help_text="For rooms: people who usually use devices here.",
                        limit_choices_to={"kind": "person"},
                        related_name="usual_rooms",
                        symmetrical=False,
                        to="inventory.owner",
                    ),
                ),
            ],
            options={
                "ordering": ["name"],
            },
        ),
        migrations.AddField(
            model_name="device",
            name="owner_fk",
            field=models.ForeignKey(
                blank=True,
                null=True,
                on_delete=django.db.models.deletion.SET_NULL,
                related_name="devices",
                to="inventory.owner",
            ),
        ),
        migrations.RunPython(populate_owners, reverse_populate_owners),
        migrations.RemoveField(
            model_name="device",
            name="owner",
        ),
        migrations.RenameField(
            model_name="device",
            old_name="owner_fk",
            new_name="owner",
        ),
    ]
