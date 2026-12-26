import json

from django.db import migrations, models


def normalize_objects(apps, schema_editor):
    history = apps.get_model("mreg", "History").objects.using(schema_editor.connection.alias)
    candidates = history.filter(action__in=["create", "update", "destroy"]).exclude(user="system-signals")
    last = 0
    while batch := list(candidates.filter(pk__gt=last).only("pk", "data").order_by("pk")[:500]):
        last = batch[-1].pk
        changed = []
        for row in batch:
            if isinstance(row.data, str):
                try:
                    obj = json.loads(row.data)
                except ValueError:
                    continue
                if isinstance(obj, dict):
                    row.data_v1 = row.data
                    row.data = obj
                    changed.append(row)
        if changed:
            history.bulk_update(changed, ["data", "data_v1"])


class Migration(migrations.Migration):
    atomic = False
    dependencies = [("mreg", "0020_ipaddress_ip_host_idx")]
    operations = [
        migrations.AlterField(model_name="history", name="user", field=models.CharField(max_length=150)),
        migrations.AddField(
            model_name="history", name="data_v1",
            field=models.TextField(blank=True, editable=False, null=True),
        ),
        migrations.RunPython(normalize_objects, migrations.RunPython.noop),
    ]
