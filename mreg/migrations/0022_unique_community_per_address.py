from django.db import migrations, models


def check_bindings(apps, schema_editor):
    mappings = apps.get_model("mreg", "HostCommunityMapping").objects.using(schema_editor.connection.alias)
    if mappings.values("ipaddress_id").annotate(total=models.Count("id")).filter(total__gt=1).exists():
        raise RuntimeError("Resolve duplicate community bindings per ipaddress_id in host_community_mapping before migrating.")


class Migration(migrations.Migration):
    dependencies = [("mreg", "0021_history_objects")]
    operations = [
        migrations.RunPython(check_bindings, migrations.RunPython.noop),
        migrations.AddConstraint(
            model_name="hostcommunitymapping",
            constraint=models.UniqueConstraint(fields=["ipaddress"], name="unique_community_per_address"),
        ),
        migrations.AlterUniqueTogether(name="hostcommunitymapping", unique_together=set()),
    ]
