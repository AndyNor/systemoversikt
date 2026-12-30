# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Update IntegrasjonKonfigurasjon so NIST CVE appears on /admin/integrasjoner/status/.
# 2026-12-30: Fetch NIST CVEs into NistCve and match against Kartoteket Programvare.
import json
import os
import random
import time
from datetime import datetime, timedelta

import pytz
import requests
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone

from sarbarhetsoversikt.integrasjon import fail_integrasjon, finish_integrasjon, start_integrasjon
from sarbarhetsoversikt.matching import rematch_nist_cves
from sarbarhetsoversikt.models import NistCve, ScanStatus


class Command(BaseCommand):
	help = "Fetch and store CVE data from NVD"

	def handle(self, *args, **options):
		self.base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0/"
		api_key = os.environ.get("NIST_CVE_APIKEY", "")
		self.headers = {
			"User-Agent": "Oslo kommune",
			"apiKey": api_key,
		}

		scan_type = "NIST CVEs"
		scan_status = ScanStatus.objects.create(scan_type=scan_type, status="in_progress", details="{}")
		int_config, runtime_t0 = start_integrasjon(
			kodeord="nist_cves",
			kilde="NIST NVD",
			protokoll="REST API",
			informasjon="NIST CVE-oversikt",
			url="https://services.nvd.nist.gov/rest/json/cves/2.0/",
			frekvens="Hver time",
			log_event_type="NIST CVE import",
			script_navn="fetch_cves.py",
		)

		try:
			cve_data = self.fetch_cves_past_3day()
			if cve_data:
				self.save_cve_data(cve_data, scan_status)
				scan_status.status = "success"
				scan_status.save()
			else:
				self.stdout.write(self.style.ERROR("No CVE data fetched."))
				scan_status.status = "error"
				scan_status.error_message = "No CVE data fetched."
				scan_status.save()
				fail_integrasjon(int_config, "No CVE data fetched.")
				return
		except Exception as e:
			scan_status.status = "error"
			scan_status.error_message = str(e)
			scan_status.save()
			fail_integrasjon(int_config, e)
			raise CommandError("An error occurred: %s" % e)

		if cve_data:
			try:
				updated = rematch_nist_cves(days=7)
				self.stdout.write("Rematched keywords on %s recent CVEs" % updated)
			except Exception as e:
				scan_status.status = "error"
				scan_status.error_message = "failed to map cves and keywords"
				scan_status.save()
				fail_integrasjon(int_config, e)
				raise CommandError("An error occurred: %s" % e)

		details = scan_status.get_details()
		processed = details.get("processed_cves", 0)
		finish_integrasjon(
			int_config,
			runtime_t0,
			"Hentet %s NIST CVE-er og matchet mot programvare." % processed,
			elementer=NistCve.objects.count(),
		)

	def fetch_cves_past_3day(self):
		today = datetime.utcnow()
		yesterday = today - timedelta(days=3)
		return self.fetch_cves(yesterday.strftime("%Y-%m-%d"), today.strftime("%Y-%m-%d"))

	def fetch_cves(self, date_start, date_end):
		retries_left = 6
		session = requests.Session()
		params = {
			"pubStartDate": "%sT00:00:00.000" % date_start,
			"pubEndDate": "%sT23:59:59.000" % date_end,
		}
		self.stdout.write("Connecting to %s" % self.base_url)
		while retries_left > 0:
			try:
				response = session.get(self.base_url, headers=self.headers, params=params, timeout=(5, 200), stream=True)
				self.stdout.write("Getting %s from service.." % response.status_code)
				if response.status_code == 200:
					data = []
					for chunk in response.iter_content(chunk_size=8192):
						data.append(chunk)
					return b"".join(data).decode("utf-8")
				self.stdout.write("Error: Received status code %s" % response.status_code)
			except requests.RequestException as e:
				self.stdout.write("Request failed: %s" % e)
			retries_left -= 1
			if retries_left > 0:
				random_wait = random.randint(250, 350)
				self.stdout.write("Waiting %s seconds for next attempt. %s retries left." % (random_wait, retries_left))
				time.sleep(random_wait)

	def save_cve_data(self, cve_data, scan_status):
		try:
			data = json.loads(cve_data)
			for item in data["vulnerabilities"]:
				cve_id = item["cve"]["id"]
				self.stdout.write("Laster inn %s" % cve_id)

				description_data = item["cve"]["descriptions"]
				description_en = next((desc["value"] for desc in description_data if desc["lang"] == "en"), None)
				description = description_en or "No description available."

				cvss_metrics = item["cve"]["metrics"].get("cvssMetricV40", None)
				if cvss_metrics is None:
					cvss_metrics = item["cve"]["metrics"].get("cvssMetricV31", None)
				if cvss_metrics is None:
					cvss_metrics = item["cve"]["metrics"].get("cvssMetricV30", None)

				cvss_data = cvss_metrics[0]["cvssData"] if cvss_metrics else {}
				cvss_score = cvss_data.get("baseScore", 0)
				cvss_vector = cvss_data.get("vectorString", "N/A")
				cvss_severity = cvss_data.get("baseSeverity", 0)

				try:
					cwe_data = item["cve"]["weaknesses"]
					cwe = next((weakness["description"][0]["value"] for weakness in cwe_data if weakness["type"] == "Secondary"), "N/A")
				except Exception:
					cwe = "N/A"

				references = json.dumps(item["cve"]["references"])
				published_date = datetime.strptime(item["cve"]["published"], "%Y-%m-%dT%H:%M:%S.%f")
				last_modified_date = datetime.strptime(item["cve"]["lastModified"], "%Y-%m-%dT%H:%M:%S.%f")
				published_date = timezone.make_aware(published_date, timezone=pytz.UTC)
				last_modified_date = timezone.make_aware(last_modified_date, timezone=pytz.UTC)

				NistCve.objects.update_or_create(
					cve_id=cve_id,
					defaults={
						"source_identifier": item["cve"]["sourceIdentifier"],
						"published_date": published_date,
						"last_modified_date": last_modified_date,
						"vuln_status": item["cve"]["vulnStatus"],
						"description": description,
						"keywords": None,
						"cvss_score": cvss_score,
						"cvss_vector": cvss_vector,
						"cvss_severity": cvss_severity,
						"cwe": cwe,
						"references": references,
					},
				)

			details = scan_status.get_details()
			details["processed_cves"] = len(data["vulnerabilities"])
			scan_status.set_details(details)
			scan_status.save()
		except Exception as e:
			scan_status.status = "error"
			scan_status.error_message = str(e)
			scan_status.save()
			self.stdout.write(self.style.ERROR("Failed to save CVE data: %s" % e))
			raise
