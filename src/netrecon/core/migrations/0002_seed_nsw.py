from django.db import migrations


def seed_nsw(apps, schema_editor):
    apps.get_model("core", "Jurisdiction").objects.using(schema_editor.connection.alias).get_or_create(
        code="NSW", defaults={"name": "New South Wales"}
    )


class Migration(migrations.Migration):
    dependencies = [("core", "0001_initial")]
    operations = [migrations.RunPython(seed_nsw, migrations.RunPython.noop)]
