# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: New app for NIST CVE, CISA, news, Shodan and HaveIBeenPwned after vulntracker merge.
from django.apps import AppConfig


class SarbarhetsoversiktConfig(AppConfig):
	default_auto_field = "django.db.models.AutoField"
	name = "sarbarhetsoversikt"
	verbose_name = "Sårbarhetsoversikt"
