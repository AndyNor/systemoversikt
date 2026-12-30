# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Replace lone UTF-16 surrogates in Shodan banners before writing PostgreSQL json/text.
# 2026-12-30: Strip NUL bytes from Shodan banners before writing PostgreSQL json/text.
# 2026-12-30: Update IntegrasjonKonfigurasjon so Shodan appears on /admin/integrasjoner/status/.
# 2026-12-30: Fetch Shodan results and mark matching CMDB servers as internet-exposed.
import datetime
import json
import os

import pytz
import shodan
from django.core.management.base import BaseCommand, CommandError
from django.db.models import Q
from django.utils import timezone

from sarbarhetsoversikt.integrasjon import fail_integrasjon, finish_integrasjon, start_integrasjon
from sarbarhetsoversikt.models import ScanStatus, ShodanScanResult
from sarbarhetsoversikt.pg_sanitize import clip_text, strip_nul
from systemoversikt.iplookup import lookup_ip_cmdb
from systemoversikt.views import push_pushover


class Command(BaseCommand):
	help = "Scans IP range and store the results in the database"

	def handle(self, *args, **options):
		scan_type = "Shodan"
		pushover_message = ""
		utc_tz = pytz.timezone("UTC")
		api_key = os.environ.get("SHODAN_API_SECRET")
		if not api_key:
			raise CommandError("SHODAN_API_SECRET environment variable not set")

		api = shodan.Shodan(api_key)
		ip_range = os.environ.get("SHODAN_SUBNET")
		if not ip_range:
			raise CommandError("SHODAN_SUBNET environment variable not set")

		scan_status = ScanStatus.objects.create(scan_type=scan_type, status="in_progress", details="{}")
		int_config, runtime_t0 = start_integrasjon(
			kodeord="shodan",
			kilde="Shodan",
			protokoll="REST API",
			informasjon="Internett-eksponerte IP-adresser",
			url="https://api.shodan.io",
			frekvens="Daglig",
			log_event_type="Shodan import",
			script_navn="fetch_shodan.py",
		)

		try:
			page = 1
			processed_ips = 0
			while True:
				results = api.search("net:%s" % ip_range, page=page)
				if not results["matches"]:
					break

				for result in results["matches"]:
					result = strip_nul(result)
					ip_address = result["ip_str"]
					port = result["port"]

					scan_timestamp = result.get("timestamp", None)
					aware_timestamp = None
					if scan_timestamp:
						scan_timestamp = datetime.datetime.strptime(scan_timestamp, "%Y-%m-%dT%H:%M:%S.%f")
						aware_timestamp = utc_tz.localize(scan_timestamp)

					self.stdout.write("%s was last scanned %s" % (ip_address, scan_timestamp))

					scan_result, created = ShodanScanResult.objects.update_or_create(
						ip_address=ip_address,
						defaults={
							"port": clip_text(port, 15) if port is not None else None,
							"transport": clip_text(result.get("transport", None), 15),
							"product": clip_text(result.get("product", None), 300),
							"vulns": json.dumps(list(result.get("vulns", {}).keys())),
							"http_status": clip_text(result.get("http", {}).get("status", None), 15) if result.get("http", {}).get("status", None) is not None else None,
							"http_title": clip_text(result.get("http", {}).get("title", None), 300),
							"http_server": clip_text(result.get("http", {}).get("server", None), 300),
							"hostnames": json.dumps(result.get("hostnames", {})),
							"data": result.get("data", []),
							"cpe23": json.dumps(result.get("cpe23", [])),
							"info": result.get("info", None),
							"scan_timestamp": aware_timestamp,
							"json_data": result,
						},
					)
					if created:
						pushover_message += "%s %s/%s %s eksponert mot Internett, sist skannet %s.\n" % (
							scan_result.ip_address,
							scan_result.transport,
							scan_result.port,
							scan_result.product,
							scan_result.scan_timestamp,
						)

					processed_ips += 1
					self.stdout.write(self.style.SUCCESS("Successfully added/updated %s" % ip_address))

				page += 1

			self._mark_recent_exposure()

			scan_status.status = "success"
			scan_status.details = json.dumps({"processed_ips": processed_ips})
			scan_status.save()
			finish_integrasjon(
				int_config,
				runtime_t0,
				"Shodan-skann ferdig. %s IP-adresser behandlet." % processed_ips,
				elementer=ShodanScanResult.objects.exclude(port=None).count(),
			)

			if pushover_message != "":
				push_pushover(pushover_message)

			self.stdout.write(self.style.SUCCESS("Successfully completed the Shodan IP range scan."))

		except Exception as e:
			self.stderr.write("Error: %s" % e)
			scan_status.status = "error"
			scan_status.error_message = str(e)
			scan_status.save()
			fail_integrasjon(int_config, e)
			raise CommandError("Error fetching data from Shodan: %s" % e)

	def _mark_recent_exposure(self):
		scan_type = "Kartoteket iplookup"
		scan_status = ScanStatus.objects.create(scan_type=scan_type, status="in_progress", details="{}")
		try:
			tidsgrense = timezone.now() - datetime.timedelta(days=5)
			looked_up = 0
			for shodan_result in ShodanScanResult.objects.filter(~Q(port=None)).filter(scan_timestamp__gte=tidsgrense):
				lookup_ip_cmdb(shodan_result.ip_address, shodan_result.port or "", mark_exposed=True)
				looked_up += 1
			scan_status.status = "success"
			scan_status.details = json.dumps({"looked_up": looked_up})
			scan_status.save()
		except Exception as e:
			scan_status.status = "error"
			scan_status.error_message = str(e)
			scan_status.save()
			raise
