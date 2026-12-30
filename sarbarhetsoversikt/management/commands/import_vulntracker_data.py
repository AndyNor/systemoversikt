# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Import vulntracker JSON dump into Kartoteket. Dump files stay out of Git.
import json
import os
from datetime import datetime, timezone as dt_timezone

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime

from sarbarhetsoversikt.matching import rematch_nist_cves
from sarbarhetsoversikt.models import (
	HaveIBeenPwnedBreachedAccounts,
	HaveIBeenPwnedBreaches,
	NewsFeed,
	NistCve,
	ScanStatus,
	ShodanComment,
	ShodanScanResult,
)
from systemoversikt.models import ExploitedVulnerability


def _aware(value):
	if value in (None, ""):
		return None
	if isinstance(value, datetime):
		dt = value
	else:
		dt = parse_datetime(str(value).replace(" ", "T", 1))
		if dt is None:
			try:
				dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
			except Exception:
				return None
	if timezone.is_naive(dt):
		return timezone.make_aware(dt, timezone=dt_timezone.utc)
	return dt


def _date(value):
	if value in (None, ""):
		return None
	if hasattr(value, "year") and not isinstance(value, datetime):
		return value
	parsed = parse_date(str(value)[:10])
	if parsed:
		return parsed
	dt = _aware(value)
	return dt.date() if dt else None


def _json_text(value):
	if value is None:
		return None
	if isinstance(value, (dict, list)):
		return json.dumps(value)
	return value


class Command(BaseCommand):
	help = "Import a vulntracker JSON dump into Kartoteket. Do not commit the dump."

	def add_arguments(self, parser):
		parser.add_argument(
			"--infile",
			default=os.path.join(settings.BASE_DIR, "vulntracker_export", "vulntracker_export.json"),
			help="Path to JSON dump produced by export_vulntracker_data",
		)
		parser.add_argument("--skip-rematch", action="store_true", help="Skip rematching NIST CVEs against Programvare")

	def handle(self, *args, **options):
		infile = options["infile"]
		if not os.path.isfile(infile):
			raise CommandError("Dump file not found: %s" % infile)

		with open(infile, "r", encoding="utf-8") as handle:
			payload = json.load(handle)

		expected = {
			"nist_cves": len(payload.get("nist_cves") or []),
			"feeds": len(payload.get("feeds") or []),
			"exploited": len(payload.get("exploited") or []),
			"shodan": len(payload.get("shodan") or []),
			"hibp_breaches": len(payload.get("hibp_breaches") or []),
			"hibp_accounts": len(payload.get("hibp_accounts") or []),
			"scan_status": len(payload.get("scan_status") or []),
			"shodan_comments": len(payload.get("shodan_comments") or []),
		}
		self.stdout.write("Dump counts: %s" % expected)

		self._import_cves(payload.get("nist_cves") or [])
		self._import_feeds(payload.get("feeds") or [])
		self._import_exploited(payload.get("exploited") or [])
		self._import_shodan(payload.get("shodan") or [])
		self._import_hibp_breaches(payload.get("hibp_breaches") or [])
		self._import_hibp_accounts(payload.get("hibp_accounts") or [])
		ScanStatus.objects.all().delete()
		self._import_scan_status(payload.get("scan_status") or [])
		self._import_comments(payload.get("shodan_comments") or [])

		if not options["skip_rematch"]:
			updated = rematch_nist_cves()
			self.stdout.write("Rematched keywords on %s NIST CVEs" % updated)

		actual = {
			"nist_cves": NistCve.objects.count(),
			"feeds": NewsFeed.objects.count(),
			"exploited": ExploitedVulnerability.objects.count(),
			"shodan": ShodanScanResult.objects.count(),
			"hibp_breaches": HaveIBeenPwnedBreaches.objects.count(),
			"hibp_accounts": HaveIBeenPwnedBreachedAccounts.objects.count(),
			"scan_status": ScanStatus.objects.count(),
			"shodan_comments": ShodanComment.objects.count(),
		}
		self.stdout.write("Kartoteket counts after import: %s" % actual)

		mismatches = []
		for key in ("nist_cves", "feeds", "shodan", "hibp_breaches", "hibp_accounts"):
			if actual[key] < expected[key]:
				mismatches.append("%s dump=%s db=%s" % (key, expected[key], actual[key]))
		if actual["exploited"] < expected["exploited"]:
			mismatches.append("exploited dump=%s db=%s" % (expected["exploited"], actual["exploited"]))
		if mismatches:
			raise CommandError("Import count mismatch: %s" % "; ".join(mismatches))
		self.stdout.write(self.style.SUCCESS("Import completed"))

	def _import_cves(self, rows):
		for row in rows:
			NistCve.objects.update_or_create(
				cve_id=row["cve_id"],
				defaults={
					"source_identifier": row.get("source_identifier") or "",
					"published_date": _aware(row.get("published_date")),
					"last_modified_date": _aware(row.get("last_modified_date")),
					"vuln_status": row.get("vuln_status") or "",
					"description": row.get("description") or "",
					"keywords": row.get("keywords"),
					"cvss_score": row.get("cvss_score"),
					"cvss_vector": row.get("cvss_vector"),
					"cvss_severity": row.get("cvss_severity"),
					"cwe": row.get("cwe"),
					"references": row.get("references") or "[]",
				},
			)
		self.stdout.write("Imported NIST CVEs: %s" % len(rows))

	def _import_feeds(self, rows):
		for row in rows:
			NewsFeed.objects.update_or_create(
				url=row["url"],
				defaults={
					"title": row.get("title"),
					"summary": row.get("summary"),
					"author": row.get("author"),
					"published": _aware(row.get("published")),
				},
			)
		self.stdout.write("Imported feeds: %s" % len(rows))

	def _import_exploited(self, rows):
		for row in rows:
			ExploitedVulnerability.objects.update_or_create(
				cve_id=row["cve_id"],
				defaults={
					"vendor_project": row.get("vendor_project") or "",
					"product": row.get("product") or "",
					"vulnerability_name": row.get("vulnerability_name") or "",
					"date_added": _date(row.get("date_added")),
					"short_description": row.get("short_description") or "",
					"required_action": row.get("required_action") or "",
					"due_date": _date(row.get("due_date")),
					"known_ransomware_campaign_use": row.get("known_ransomware_campaign_use") or "",
				},
			)
		self.stdout.write("Imported CISA exploited: %s" % len(rows))

	def _import_shodan(self, rows):
		for row in rows:
			json_data = row.get("json_data")
			if isinstance(json_data, str) and json_data:
				try:
					json_data = json.loads(json_data)
				except Exception:
					json_data = None
			obj, created = ShodanScanResult.objects.update_or_create(
				ip_address=row["ip_address"],
				defaults={
					"port": row.get("port"),
					"transport": row.get("transport"),
					"product": row.get("product"),
					"vulns": _json_text(row.get("vulns")),
					"http_status": row.get("http_status"),
					"http_title": row.get("http_title"),
					"http_server": row.get("http_server"),
					"hostnames": _json_text(row.get("hostnames")),
					"data": _json_text(row.get("data")),
					"cpe23": _json_text(row.get("cpe23")),
					"info": row.get("info"),
					"json_data": json_data,
					"comments": row.get("comments"),
					"scan_timestamp": _aware(row.get("scan_timestamp")),
				},
			)
			# Keep original created_at when importing a new row.
			created_at = _aware(row.get("created_at"))
			if created and created_at:
				ShodanScanResult.objects.filter(pk=obj.pk).update(created_at=created_at)
		self.stdout.write("Imported Shodan rows: %s" % len(rows))

	def _import_hibp_breaches(self, rows):
		for row in rows:
			defaults = {
				"title": (row.get("title") or "")[:100],
				"domain": (row.get("domain") or "")[:100],
				"breach_date": _date(row.get("breach_date")),
				"added_date": _aware(row.get("added_date")),
				"modified_date": _aware(row.get("modified_date")),
				"pwn_count": row.get("pwn_count") or 0,
				"description": row.get("description") or "",
				"logo_path": row.get("logo_path") or "https://haveibeenpwned.com/",
				"data_classes": row.get("data_classes") or "[]",
				"is_verified": bool(row.get("is_verified")),
				"is_fabricated": bool(row.get("is_fabricated")),
				"is_sensitive": bool(row.get("is_sensitive")),
				"is_retired": bool(row.get("is_retired")),
				"is_spam_list": bool(row.get("is_spam_list")),
				"is_malware": bool(row.get("is_malware")),
				"is_subscription_free": bool(row.get("is_subscription_free")),
			}
			existing = HaveIBeenPwnedBreaches.objects.filter(name=row["name"]).order_by("-added_date").first()
			if existing:
				for field, value in defaults.items():
					setattr(existing, field, value)
				existing.save()
			else:
				HaveIBeenPwnedBreaches.objects.create(name=row["name"], **defaults)
		self.stdout.write("Imported HIBP breaches: %s" % len(rows))

	def _import_hibp_accounts(self, rows):
		for row in rows:
			existing = HaveIBeenPwnedBreachedAccounts.objects.filter(email_address=row["email_address"]).first()
			defaults = {
				"breached_sites": row.get("breached_sites") or "[]",
				"comment": row.get("comment"),
				"domain": row.get("domain"),
			}
			if existing:
				for field, value in defaults.items():
					setattr(existing, field, value)
				existing.save()
			else:
				HaveIBeenPwnedBreachedAccounts.objects.create(email_address=row["email_address"], **defaults)
		self.stdout.write("Imported HIBP accounts: %s" % len(rows))

	def _import_scan_status(self, rows):
		for row in rows:
			completed_at = _aware(row.get("completed_at"))
			status = row.get("status") or "error"
			if status not in ("success", "error"):
				status = "error" if status != "success" else status
			obj = ScanStatus.objects.create(
				scan_type=row.get("scan_type") or "",
				status=status if status in ("success", "error") else "error",
				details=row.get("details"),
				error_message=row.get("error_message"),
			)
			if completed_at:
				ScanStatus.objects.filter(pk=obj.pk).update(completed_at=completed_at)
		self.stdout.write("Imported scan status rows: %s" % len(rows))

	def _import_comments(self, rows):
		imported = 0
		for row in rows:
			ip_address = row.get("ip_address")
			result = None
			if ip_address:
				result = ShodanScanResult.objects.filter(ip_address=ip_address).first()
			if result is None and row.get("object_id"):
				result = ShodanScanResult.objects.filter(pk=row.get("object_id")).first()
			if result is None:
				continue
			ShodanComment.objects.update_or_create(
				shodan_result=result,
				defaults={"content": row.get("content") or ""},
			)
			imported += 1
		self.stdout.write("Imported Shodan comments: %s" % imported)
