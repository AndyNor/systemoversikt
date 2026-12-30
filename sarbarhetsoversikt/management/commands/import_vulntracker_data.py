# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Sanitize lone UTF-16 surrogates in Shodan JSON so PostgreSQL jsonb accepts the rows.
# 2026-12-30: Bulk-upsert vulntracker rows, stream SQLite dumps, and strip PostgreSQL-illegal NUL bytes.
# 2026-12-30: Import vulntracker JSON dump into Kartoteket. Dump files stay out of Git.
import json
import os
import sqlite3
from datetime import datetime, timezone as dt_timezone

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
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
from sarbarhetsoversikt.pg_sanitize import clip_text, strip_nul
from systemoversikt.models import ExploitedVulnerability

CVE_BATCH_SIZE = 1000
FEED_BATCH_SIZE = 1000
SHODAN_BATCH_SIZE = 10
HIBP_BATCH_SIZE = 1000
STATUS_BATCH_SIZE = 1000

LIVE_SCAN_TYPES = (
	"NIST CVEs",
	"CISA exploited",
	"RSS feeds",
	"Shodan",
	"HaveIBeenPwned",
	"Kartoteket iplookup",
	"Kartoteket app",
	"Kartoteket knownexp",
)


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
	value = strip_nul(value)
	if value is None:
		return None
	if isinstance(value, (dict, list)):
		return json.dumps(value)
	return value


def _json_obj(value):
	value = strip_nul(value)
	if isinstance(value, str) and value:
		try:
			value = json.loads(value)
		except Exception:
			return None
	return strip_nul(value)


def _chunks(rows, size):
	chunk = []
	for row in rows:
		chunk.append(row)
		if len(chunk) >= size:
			yield chunk
			chunk = []
	if chunk:
		yield chunk


def _sqlite_table_exists(conn, name):
	cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,))
	return cur.fetchone() is not None


class JsonDumpSource(object):
	def __init__(self, path):
		if not os.path.isfile(path):
			raise CommandError("Dump file not found: %s" % path)
		with open(path, "r", encoding="utf-8") as handle:
			self.payload = json.load(handle)

	def counts(self):
		return {
			"nist_cves": len(self.payload.get("nist_cves") or []),
			"feeds": len(self.payload.get("feeds") or []),
			"exploited": len(self.payload.get("exploited") or []),
			"shodan": len(self.payload.get("shodan") or []),
			"hibp_breaches": len(self.payload.get("hibp_breaches") or []),
			"hibp_accounts": len(self.payload.get("hibp_accounts") or []),
			"scan_status": len(self.payload.get("scan_status") or []),
			"shodan_comments": len(self.payload.get("shodan_comments") or []),
		}

	def iter_rows(self, key):
		for row in self.payload.get(key) or []:
			yield row


class SqliteDumpSource(object):
	def __init__(self, path):
		if not os.path.isfile(path):
			raise CommandError("SQLite file not found: %s" % path)
		self.path = path
		self.conn = sqlite3.connect("file:%s?mode=ro" % os.path.abspath(path).replace("\\", "/"), uri=True)
		self.conn.row_factory = sqlite3.Row

	def close(self):
		self.conn.close()

	def _count(self, table, where_sql="", params=()):
		if not _sqlite_table_exists(self.conn, table):
			return 0
		sql = "SELECT COUNT(*) FROM %s" % table
		if where_sql:
			sql += " WHERE " + where_sql
		return self.conn.execute(sql, params).fetchone()[0]

	def counts(self):
		placeholders = ",".join(["?"] * len(LIVE_SCAN_TYPES))
		comment_count = 0
		if _sqlite_table_exists(self.conn, "vulnapp_comment") and _sqlite_table_exists(self.conn, "django_content_type"):
			comment_count = self.conn.execute(
				"""
				SELECT COUNT(*)
				FROM vulnapp_comment c
				JOIN django_content_type t ON t.id = c.content_type_id
				WHERE t.app_label = 'vulnapp' AND t.model = 'shodanscanresult'
				"""
			).fetchone()[0]
		return {
			"nist_cves": self._count("vulnapp_cve"),
			"feeds": self._count("vulnapp_feed"),
			"exploited": self._count("vulnapp_exploitedvulnerability"),
			"shodan": self._count("vulnapp_shodanscanresult"),
			"hibp_breaches": self._count("vulnapp_haveibeenpwnedbreaches"),
			"hibp_accounts": self._count("vulnapp_haveibeenpwnedbreachedaccounts"),
			"scan_status": self._count("vulnapp_scanstatus", "scan_type IN (%s)" % placeholders, LIVE_SCAN_TYPES),
			"shodan_comments": comment_count,
		}

	def _iter_sql(self, sql, params=()):
		cur = self.conn.execute(sql, params)
		while True:
			rows = cur.fetchmany(1000)
			if not rows:
				break
			for row in rows:
				yield dict(row)

	def iter_rows(self, key):
		if key == "nist_cves" and _sqlite_table_exists(self.conn, "vulnapp_cve"):
			return self._iter_sql("SELECT * FROM vulnapp_cve")
		if key == "feeds" and _sqlite_table_exists(self.conn, "vulnapp_feed"):
			return self._iter_sql("SELECT * FROM vulnapp_feed")
		if key == "exploited" and _sqlite_table_exists(self.conn, "vulnapp_exploitedvulnerability"):
			return self._iter_sql("SELECT * FROM vulnapp_exploitedvulnerability")
		if key == "shodan" and _sqlite_table_exists(self.conn, "vulnapp_shodanscanresult"):
			return self._iter_sql("SELECT * FROM vulnapp_shodanscanresult")
		if key == "hibp_breaches" and _sqlite_table_exists(self.conn, "vulnapp_haveibeenpwnedbreaches"):
			return self._iter_sql("SELECT * FROM vulnapp_haveibeenpwnedbreaches")
		if key == "hibp_accounts" and _sqlite_table_exists(self.conn, "vulnapp_haveibeenpwnedbreachedaccounts"):
			return self._iter_sql("SELECT * FROM vulnapp_haveibeenpwnedbreachedaccounts")
		if key == "scan_status" and _sqlite_table_exists(self.conn, "vulnapp_scanstatus"):
			placeholders = ",".join(["?"] * len(LIVE_SCAN_TYPES))
			return self._iter_sql(
				"SELECT * FROM vulnapp_scanstatus WHERE scan_type IN (%s)" % placeholders,
				LIVE_SCAN_TYPES,
			)
		if key == "shodan_comments":
			if not _sqlite_table_exists(self.conn, "vulnapp_comment") or not _sqlite_table_exists(self.conn, "django_content_type"):
				return iter(())
			return self._iter_sql(
				"""
				SELECT c.id, c.content, c.created_at, c.updated_at, c.object_id, s.ip_address
				FROM vulnapp_comment c
				JOIN django_content_type t ON t.id = c.content_type_id
				LEFT JOIN vulnapp_shodanscanresult s ON CAST(s.id AS TEXT) = c.object_id
				WHERE t.app_label = 'vulnapp' AND t.model = 'shodanscanresult'
				"""
			)
		return iter(())


class Command(BaseCommand):
	help = "Import a vulntracker JSON or SQLite dump into Kartoteket. Do not commit the dump."

	def add_arguments(self, parser):
		parser.add_argument(
			"--infile",
			default=os.path.join(settings.BASE_DIR, "vulntracker_export", "vulntracker_export.json"),
			help="Path to JSON dump produced by export_vulntracker_data",
		)
		parser.add_argument(
			"--sqlite",
			default=None,
			help="Path to unpacked vulntracker SQLite dump. Preferred for large production imports.",
		)
		parser.add_argument("--skip-rematch", action="store_true", help="Skip rematching NIST CVEs against Programvare")

	def handle(self, *args, **options):
		sqlite_path = options.get("sqlite")
		source = None
		try:
			if sqlite_path:
				source = SqliteDumpSource(sqlite_path)
			else:
				source = JsonDumpSource(options["infile"])

			expected = source.counts()
			self.stdout.write("Dump counts: %s" % expected)

			self._import_cves(source.iter_rows("nist_cves"), expected["nist_cves"])
			self._import_feeds(source.iter_rows("feeds"), expected["feeds"])
			self._import_exploited(source.iter_rows("exploited"), expected["exploited"])
			self._import_shodan(source.iter_rows("shodan"), expected["shodan"])
			self._import_hibp_breaches(source.iter_rows("hibp_breaches"), expected["hibp_breaches"])
			self._import_hibp_accounts(source.iter_rows("hibp_accounts"), expected["hibp_accounts"])
			ScanStatus.objects.all().delete()
			self._import_scan_status(source.iter_rows("scan_status"), expected["scan_status"])
			self._import_comments(source.iter_rows("shodan_comments"))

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
		finally:
			if isinstance(source, SqliteDumpSource):
				source.close()

	def _bulk_upsert(self, model, objects, unique_fields, update_fields, batch_size):
		if not objects:
			return
		try:
			with transaction.atomic():
				model.objects.bulk_create(
					objects,
					batch_size=batch_size,
					update_conflicts=True,
					unique_fields=unique_fields,
					update_fields=update_fields,
				)
		except Exception as exc:
			self.stderr.write("Bulk upsert failed for %s (%s). Retrying row by row." % (model.__name__, exc))
			for obj in objects:
				lookup = {field: getattr(obj, field) for field in unique_fields}
				defaults = {field: getattr(obj, field) for field in update_fields}
				try:
					model.objects.update_or_create(defaults=defaults, **lookup)
				except Exception as row_exc:
					self.stderr.write("Skipped %s %s: %s" % (model.__name__, lookup, row_exc))

	def _progress(self, label, done, total):
		self.stdout.write("%s: %s/%s" % (label, done, total))

	def _import_cves(self, rows, total):
		done = 0
		update_fields = [
			"source_identifier",
			"published_date",
			"last_modified_date",
			"vuln_status",
			"description",
			"keywords",
			"cvss_score",
			"cvss_vector",
			"cvss_severity",
			"cwe",
			"references",
		]
		for chunk in _chunks(rows, CVE_BATCH_SIZE):
			objects = []
			for row in chunk:
				cve_id = clip_text(row.get("cve_id"), 50)
				if not cve_id:
					continue
				objects.append(
					NistCve(
						cve_id=cve_id,
						source_identifier=clip_text(row.get("source_identifier") or "", 100),
						published_date=_aware(row.get("published_date")),
						last_modified_date=_aware(row.get("last_modified_date")),
						vuln_status=clip_text(row.get("vuln_status") or "", 50),
						description=strip_nul(row.get("description") or ""),
						keywords=strip_nul(row.get("keywords")),
						cvss_score=row.get("cvss_score"),
						cvss_vector=clip_text(row.get("cvss_vector"), 255),
						cvss_severity=clip_text(row.get("cvss_severity"), 50),
						cwe=clip_text(row.get("cwe"), 50),
						references=strip_nul(row.get("references") or "[]"),
					)
				)
			self._bulk_upsert(NistCve, objects, ["cve_id"], update_fields, CVE_BATCH_SIZE)
			done += len(chunk)
			self._progress("Imported NIST CVEs", done, total)
		self.stdout.write("Imported NIST CVEs: %s" % done)

	def _import_feeds(self, rows, total):
		done = 0
		update_fields = ["title", "summary", "author", "published"]
		for chunk in _chunks(rows, FEED_BATCH_SIZE):
			objects = []
			for row in chunk:
				url = strip_nul(row.get("url"))
				if not url:
					continue
				objects.append(
					NewsFeed(
						url=url,
						title=strip_nul(row.get("title")),
						summary=strip_nul(row.get("summary")),
						author=strip_nul(row.get("author")),
						published=_aware(row.get("published")),
					)
				)
			self._bulk_upsert(NewsFeed, objects, ["url"], update_fields, FEED_BATCH_SIZE)
			done += len(chunk)
			self._progress("Imported feeds", done, total)
		self.stdout.write("Imported feeds: %s" % done)

	def _import_exploited(self, rows, total):
		done = 0
		update_fields = [
			"vendor_project",
			"product",
			"vulnerability_name",
			"date_added",
			"short_description",
			"required_action",
			"due_date",
			"known_ransomware_campaign_use",
		]
		for chunk in _chunks(rows, CVE_BATCH_SIZE):
			objects = []
			for row in chunk:
				cve_id = clip_text(row.get("cve_id"), 20)
				if not cve_id:
					continue
				objects.append(
					ExploitedVulnerability(
						cve_id=cve_id,
						vendor_project=clip_text(row.get("vendor_project") or "", 255),
						product=clip_text(row.get("product") or "", 255),
						vulnerability_name=clip_text(row.get("vulnerability_name") or "", 255),
						date_added=_date(row.get("date_added")),
						short_description=strip_nul(row.get("short_description") or ""),
						required_action=strip_nul(row.get("required_action") or ""),
						due_date=_date(row.get("due_date")),
						known_ransomware_campaign_use=clip_text(row.get("known_ransomware_campaign_use") or "", 255),
					)
				)
			self._bulk_upsert(ExploitedVulnerability, objects, ["cve_id"], update_fields, CVE_BATCH_SIZE)
			done += len(chunk)
			self._progress("Imported CISA exploited", done, total)
		self.stdout.write("Imported CISA exploited: %s" % done)

	def _shodan_object(self, row):
		ip_address = clip_text(row.get("ip_address"), 15)
		if not ip_address:
			return None
		return ShodanScanResult(
			ip_address=ip_address,
			port=clip_text(row.get("port"), 15) if row.get("port") is not None else None,
			transport=clip_text(row.get("transport"), 15),
			product=clip_text(row.get("product"), 300),
			vulns=_json_text(row.get("vulns")),
			http_status=clip_text(row.get("http_status"), 15) if row.get("http_status") is not None else None,
			http_title=clip_text(row.get("http_title"), 300),
			http_server=clip_text(row.get("http_server"), 300),
			hostnames=_json_text(row.get("hostnames")),
			data=_json_text(row.get("data")),
			cpe23=_json_text(row.get("cpe23")),
			info=strip_nul(row.get("info")),
			json_data=_json_obj(row.get("json_data")),
			comments=strip_nul(row.get("comments")),
			scan_timestamp=_aware(row.get("scan_timestamp")),
		)

	def _import_shodan(self, rows, total):
		done = 0
		update_fields = [
			"port",
			"transport",
			"product",
			"vulns",
			"http_status",
			"http_title",
			"http_server",
			"hostnames",
			"data",
			"cpe23",
			"info",
			"json_data",
			"comments",
			"scan_timestamp",
		]
		created_at_by_ip = {}
		for chunk in _chunks(rows, SHODAN_BATCH_SIZE):
			objects = []
			for row in chunk:
				obj = self._shodan_object(row)
				if obj is None:
					continue
				objects.append(obj)
				created_at = _aware(row.get("created_at"))
				if created_at:
					created_at_by_ip[obj.ip_address] = created_at
			self._bulk_upsert(ShodanScanResult, objects, ["ip_address"], update_fields, SHODAN_BATCH_SIZE)
			done += len(chunk)
			self._progress("Imported Shodan rows", done, total)

		if created_at_by_ip:
			to_update = []
			for obj in ShodanScanResult.objects.filter(ip_address__in=list(created_at_by_ip.keys())):
				created_at = created_at_by_ip.get(obj.ip_address)
				if created_at and obj.created_at != created_at:
					obj.created_at = created_at
					to_update.append(obj)
			if to_update:
				ShodanScanResult.objects.bulk_update(to_update, ["created_at"], batch_size=SHODAN_BATCH_SIZE)
		self.stdout.write("Imported Shodan rows: %s" % done)

	def _import_hibp_breaches(self, rows, total):
		existing = {}
		for obj in HaveIBeenPwnedBreaches.objects.all().order_by("added_date"):
			existing[obj.name] = obj
		to_create = []
		to_update = []
		done = 0
		update_fields = [
			"title",
			"domain",
			"breach_date",
			"added_date",
			"modified_date",
			"pwn_count",
			"description",
			"logo_path",
			"data_classes",
			"is_verified",
			"is_fabricated",
			"is_sensitive",
			"is_retired",
			"is_spam_list",
			"is_malware",
			"is_subscription_free",
		]
		for row in rows:
			name = clip_text(row.get("name"), 100)
			if not name:
				continue
			defaults = {
				"title": clip_text(row.get("title") or "", 100),
				"domain": clip_text(row.get("domain") or "", 100),
				"breach_date": _date(row.get("breach_date")),
				"added_date": _aware(row.get("added_date")),
				"modified_date": _aware(row.get("modified_date")),
				"pwn_count": row.get("pwn_count") or 0,
				"description": strip_nul(row.get("description") or ""),
				"logo_path": clip_text(row.get("logo_path") or "https://haveibeenpwned.com/", 200),
				"data_classes": strip_nul(row.get("data_classes") or "[]"),
				"is_verified": bool(row.get("is_verified")),
				"is_fabricated": bool(row.get("is_fabricated")),
				"is_sensitive": bool(row.get("is_sensitive")),
				"is_retired": bool(row.get("is_retired")),
				"is_spam_list": bool(row.get("is_spam_list")),
				"is_malware": bool(row.get("is_malware")),
				"is_subscription_free": bool(row.get("is_subscription_free")),
			}
			obj = existing.get(name)
			if obj:
				for field, value in defaults.items():
					setattr(obj, field, value)
				to_update.append(obj)
			else:
				obj = HaveIBeenPwnedBreaches(name=name, **defaults)
				existing[name] = obj
				to_create.append(obj)
			done += 1
			if len(to_create) >= HIBP_BATCH_SIZE:
				HaveIBeenPwnedBreaches.objects.bulk_create(to_create, batch_size=HIBP_BATCH_SIZE)
				to_create = []
			if len(to_update) >= HIBP_BATCH_SIZE:
				HaveIBeenPwnedBreaches.objects.bulk_update(to_update, update_fields, batch_size=HIBP_BATCH_SIZE)
				to_update = []
				self._progress("Imported HIBP breaches", done, total)
		if to_create:
			HaveIBeenPwnedBreaches.objects.bulk_create(to_create, batch_size=HIBP_BATCH_SIZE)
		if to_update:
			HaveIBeenPwnedBreaches.objects.bulk_update(to_update, update_fields, batch_size=HIBP_BATCH_SIZE)
		self.stdout.write("Imported HIBP breaches: %s" % done)

	def _import_hibp_accounts(self, rows, total):
		existing = {}
		for obj in HaveIBeenPwnedBreachedAccounts.objects.all():
			existing[obj.email_address] = obj
		to_create = []
		to_update = []
		done = 0
		update_fields = ["breached_sites", "comment", "domain"]
		for row in rows:
			email_address = clip_text(row.get("email_address"), 150)
			if not email_address:
				continue
			defaults = {
				"breached_sites": strip_nul(row.get("breached_sites") or "[]"),
				"comment": strip_nul(row.get("comment")),
				"domain": clip_text(row.get("domain"), 150),
			}
			obj = existing.get(email_address)
			if obj and obj.pk:
				for field, value in defaults.items():
					setattr(obj, field, value)
				to_update.append(obj)
			elif obj and not obj.pk:
				for field, value in defaults.items():
					setattr(obj, field, value)
			else:
				obj = HaveIBeenPwnedBreachedAccounts(email_address=email_address, **defaults)
				existing[email_address] = obj
				to_create.append(obj)
			done += 1
			if len(to_create) >= HIBP_BATCH_SIZE:
				HaveIBeenPwnedBreachedAccounts.objects.bulk_create(to_create, batch_size=HIBP_BATCH_SIZE)
				to_create = []
			if len(to_update) >= HIBP_BATCH_SIZE:
				HaveIBeenPwnedBreachedAccounts.objects.bulk_update(to_update, update_fields, batch_size=HIBP_BATCH_SIZE)
				to_update = []
			if done % HIBP_BATCH_SIZE == 0:
				self._progress("Imported HIBP accounts", done, total)
		if to_create:
			HaveIBeenPwnedBreachedAccounts.objects.bulk_create(to_create, batch_size=HIBP_BATCH_SIZE)
		if to_update:
			HaveIBeenPwnedBreachedAccounts.objects.bulk_update(to_update, update_fields, batch_size=HIBP_BATCH_SIZE)
		self.stdout.write("Imported HIBP accounts: %s" % done)

	def _import_scan_status(self, rows, total):
		done = 0
		for chunk in _chunks(rows, STATUS_BATCH_SIZE):
			objects = []
			completed_at_values = []
			for row in chunk:
				status = row.get("status") or "error"
				if status not in ("success", "error"):
					status = "error"
				objects.append(
					ScanStatus(
						scan_type=clip_text(row.get("scan_type") or "", 200),
						status=status,
						details=strip_nul(row.get("details")),
						error_message=strip_nul(row.get("error_message")),
					)
				)
				completed_at_values.append(_aware(row.get("completed_at")))
			created = ScanStatus.objects.bulk_create(objects, batch_size=STATUS_BATCH_SIZE)
			to_update = []
			for obj, completed_at in zip(created, completed_at_values):
				if completed_at and obj.pk:
					obj.completed_at = completed_at
					to_update.append(obj)
			if to_update:
				ScanStatus.objects.bulk_update(to_update, ["completed_at"], batch_size=STATUS_BATCH_SIZE)
			done += len(chunk)
			self._progress("Imported scan status rows", done, total)
		self.stdout.write("Imported scan status rows: %s" % done)

	def _import_comments(self, rows):
		results_by_ip = {
			ip: pk
			for ip, pk in ShodanScanResult.objects.values_list("ip_address", "pk")
		}
		results_by_id = set(ShodanScanResult.objects.values_list("pk", flat=True))
		existing = {
			comment.shodan_result_id: comment
			for comment in ShodanComment.objects.all()
		}
		to_create = []
		to_update = []
		imported = 0
		for row in rows:
			result_id = None
			ip_address = row.get("ip_address")
			if ip_address:
				result_id = results_by_ip.get(ip_address)
			if result_id is None and row.get("object_id"):
				try:
					object_id = int(row.get("object_id"))
				except (TypeError, ValueError):
					object_id = None
				if object_id in results_by_id:
					result_id = object_id
			if result_id is None:
				continue
			content = strip_nul(row.get("content") or "")
			comment = existing.get(result_id)
			if comment:
				comment.content = content
				to_update.append(comment)
			else:
				comment = ShodanComment(shodan_result_id=result_id, content=content)
				existing[result_id] = comment
				to_create.append(comment)
			imported += 1
		if to_create:
			ShodanComment.objects.bulk_create(to_create, batch_size=HIBP_BATCH_SIZE)
		if to_update:
			ShodanComment.objects.bulk_update(to_update, ["content"], batch_size=HIBP_BATCH_SIZE)
		self.stdout.write("Imported Shodan comments: %s" % imported)
