from django.contrib.postgres.operations import AddIndexConcurrently
from django.db import migrations, models


class Migration(migrations.Migration):
    atomic = False
    dependencies = [("mreg", "0019_ldap_user_activity")]

    operations = [
        AddIndexConcurrently(
            model_name="ipaddress",
            index=models.Index(fields=["ipaddress"], include=["host"], name="ipaddress_ip_host_idx"),
        ),
    ]
