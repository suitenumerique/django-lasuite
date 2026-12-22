from django.db import migrations, models


class Migration(migrations.Migration):
    dependencies = [
        ("lasuite_labels", "0001_initial"),
    ]

    operations = [
        migrations.AddField(
            model_name="labelauditevent",
            name="actor_reference",
            field=models.CharField(
                blank=True,
                help_text="the actor's identifier at the time of the act, kept when the account goes",
                max_length=255,
            ),
        ),
        migrations.AddField(
            model_name="labelauditevent",
            name="profile_code",
            field=models.CharField(
                blank=True, default="", help_text="the profile code the act was performed under", max_length=64
            ),
        ),
    ]
