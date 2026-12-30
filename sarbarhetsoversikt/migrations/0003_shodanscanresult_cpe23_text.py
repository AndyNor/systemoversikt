# Generated manually on 2026-12-30
# 2026-12-30: Store Shodan cpe23 as TextField so JSON CPE lists longer than 300 chars fit.

from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ("sarbarhetsoversikt", "0002_nistcve_cvss_vector_length"),
    ]

    operations = [
        migrations.AlterField(
            model_name="shodanscanresult",
            name="cpe23",
            field=models.TextField(null=True),
        ),
    ]
