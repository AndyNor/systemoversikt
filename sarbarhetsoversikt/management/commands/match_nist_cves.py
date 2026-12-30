# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Rematch stored NIST CVEs against current Kartoteket Programvare.
from django.core.management.base import BaseCommand

from sarbarhetsoversikt.matching import rematch_nist_cves


class Command(BaseCommand):
	help = "Match NIST CVE descriptions against programvare flagged for CVE overview"

	def add_arguments(self, parser):
		parser.add_argument("--days", type=int, default=None, help="Only rematch CVEs published in the last N days. Default: all.")

	def handle(self, *args, **options):
		updated = rematch_nist_cves(days=options["days"])
		self.stdout.write(self.style.SUCCESS("Updated keywords on %s CVEs" % updated))
