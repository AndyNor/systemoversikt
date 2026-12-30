# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Require local hibp_domains.txt – domain list is copied manually and not stored in Git.
# 2026-12-30: Update IntegrasjonKonfigurasjon so HaveIBeenPwned appears on /admin/integrasjoner/status/.
# 2026-12-30: Fetch HaveIBeenPwned breaches and domain accounts into Kartoteket.
import json
import os

import requests
from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction

from sarbarhetsoversikt.integrasjon import fail_integrasjon, finish_integrasjon, start_integrasjon
from sarbarhetsoversikt.models import HaveIBeenPwnedBreachedAccounts, HaveIBeenPwnedBreaches, ScanStatus


class Command(BaseCommand):
	help = "Fetches data from HaveIBeenPwned API and updates the database"

	def handle(self, *args, **options):
		api_key = os.environ.get("HAVEIBEENPWNED_API_KEY", "")
		if not api_key:
			raise CommandError("HAVEIBEENPWNED_API_KEY environment variable not set")
		self.api_key = api_key
		scan_status = ScanStatus.objects.create(scan_type="HaveIBeenPwned", status="in_progress", details="{}")
		int_config, runtime_t0 = start_integrasjon(
			kodeord="haveibeenpwned",
			kilde="Have I Been Pwned",
			protokoll="REST API",
			informasjon="Have I Been Pwned",
			url="https://haveibeenpwned.com/api/v3/",
			frekvens="Daglig",
			log_event_type="HaveIBeenPwned import",
			script_navn="fetch_haveibeenpwned.py",
		)
		try:
			self.stdout.write(self.style.SUCCESS("Starting the breach data update process..."))
			self.fetch_and_update_breaches(scan_status)
			self.fetch_breached_domains(scan_status)
			scan_status.status = "success"
			scan_status.details = json.dumps({"details": "Complete"})
			scan_status.save()
			finish_integrasjon(
				int_config,
				runtime_t0,
				"HaveIBeenPwned oppdatert. %s brudd, %s kontoer." % (
					HaveIBeenPwnedBreaches.objects.count(),
					HaveIBeenPwnedBreachedAccounts.objects.count(),
				),
				elementer=HaveIBeenPwnedBreaches.objects.count(),
			)
			self.stdout.write(self.style.SUCCESS("Successfully completed the breach data update process."))
		except Exception as e:
			self.stdout.write(self.style.ERROR("An error occurred: %s" % e))
			scan_status.status = "error"
			scan_status.error_message = str(e)
			scan_status.save()
			fail_integrasjon(int_config, e)

	def fetch_and_update_breaches(self, scan_status):
		headers = {
			"hibp-api-key": self.api_key,
			"Content-Type": "application/json",
		}
		api_endpoint = "https://haveibeenpwned.com/api/v3/breaches"
		response = requests.get(api_endpoint, headers=headers, timeout=60)
		if response.status_code == 200:
			breaches_data = response.json()
			for item in breaches_data:
				breach, created = HaveIBeenPwnedBreaches.objects.update_or_create(
					name=item.get("Name", ""),
					defaults={
						"title": item.get("Title", ""),
						"domain": item.get("Domain", ""),
						"breach_date": item.get("BreachDate", ""),
						"added_date": item["AddedDate"],
						"modified_date": item["ModifiedDate"],
						"pwn_count": item.get("PwnCount", 0),
						"description": item.get("Description", ""),
						"logo_path": item.get("LogoPath", "") or "https://haveibeenpwned.com/",
						"data_classes": json.dumps(item.get("DataClasses", [])),
						"is_verified": item.get("IsVerified", False),
						"is_fabricated": item.get("IsFabricated", False),
						"is_sensitive": item.get("IsSensitive", False),
						"is_retired": item.get("IsRetired", False),
						"is_spam_list": item.get("IsSpamList", False),
						"is_malware": item.get("IsMalware", False),
						"is_subscription_free": item.get("IsSubscriptionFree", False),
					},
				)
				action = "Added" if created else "Updated"
				self.stdout.write(self.style.SUCCESS("%s breach: %s" % (action, breach.name)))
		else:
			self.stdout.write(self.style.ERROR("Failed to fetch data"))
			raise CommandError("Failed to fetch breaches data.")

	def fetch_breached_domains(self, scan_status):
		domains_list_path = os.path.join(settings.BASE_DIR, "sarbarhetsoversikt", "data", "hibp_domains.txt")
		if not os.path.isfile(domains_list_path):
			raise CommandError(
				"Missing %s. Copy hibp_domains.txt from vulntracker; do not commit it." % domains_list_path
			)
		with open(domains_list_path, "r") as file:
			domains = [line.strip() for line in file if line.strip()]

		headers = {
			"hibp-api-key": self.api_key,
			"Accept": "application/json",
		}

		for domain in domains:
			self.check_breached_accounts_for_domain(domain, headers, scan_status)

	@transaction.atomic
	def check_breached_accounts_for_domain(self, domain, headers, scan_status):
		api_endpoint = "https://haveibeenpwned.com/api/v3/breacheddomain/%s" % domain
		response = requests.get(api_endpoint, headers=headers, timeout=60)

		if response.status_code == 200:
			breaches_data = response.json()
			for user, breached_sites in breaches_data.items():
				email_address = "%s@%s" % (user, domain)
				HaveIBeenPwnedBreachedAccounts.objects.update_or_create(
					email_address=email_address,
					defaults={
						"breached_sites": json.dumps(breached_sites),
						"domain": domain,
					},
				)
			self.stdout.write(self.style.NOTICE("Loaded breach data for domain: %s" % domain))
		elif response.status_code == 404:
			self.stdout.write(self.style.NOTICE("No breach data found for domain: %s" % domain))
		else:
			self.stdout.write(self.style.ERROR("Failed to fetch breach data for domain: %s, Status Code: %s" % (domain, response.status_code)))
			raise CommandError("Failed to fetch breached domain data for: %s" % domain)
