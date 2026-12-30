# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Wrapper that runs the standalone vulntracker SQLite export.
import os
import subprocess
import sys

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError


class Command(BaseCommand):
	help = "Export live vulntracker SQLite tables to a gitignored JSON dump"

	def add_arguments(self, parser):
		parser.add_argument(
			"--sqlite",
			default=os.path.join(os.path.dirname(settings.BASE_DIR), "vulntracker", "db.sqlite3"),
			help="Path to vulntracker db.sqlite3",
		)
		parser.add_argument(
			"--out",
			default=os.path.join(settings.BASE_DIR, "vulntracker_export", "vulntracker_export.json"),
			help="Output JSON path (keep out of Git)",
		)

	def handle(self, *args, **options):
		script = os.path.join(settings.BASE_DIR, "oslokommune", "export_vulntracker_data.py")
		cmd = [sys.executable, script, "--sqlite", options["sqlite"], "--out", options["out"]]
		self.stdout.write("Running %s" % " ".join(cmd))
		result = subprocess.run(cmd)
		if result.returncode != 0:
			raise CommandError("Export failed with code %s" % result.returncode)
