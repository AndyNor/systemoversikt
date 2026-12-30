# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Store Shodan cpe23 as TextField so JSON CPE lists longer than 300 chars fit.
# 2026-12-30: Expand NistCve.cvss_vector to 255 so CVSS 4.0 vectors fit in PostgreSQL.
# 2026-12-30: Models moved from vulntracker. NIST CVEs use NistCve to avoid clash with Defender CVE.
import json

from django.db import models

from systemoversikt.models import ExploitedVulnerability


class NistCve(models.Model):
	# NIST NVD CVE entries used by the CVE overview.
	cve_id = models.CharField(max_length=50, unique=True, db_index=True)
	source_identifier = models.CharField(max_length=100)
	published_date = models.DateTimeField(db_index=True)
	last_modified_date = models.DateTimeField()
	vuln_status = models.CharField(max_length=50)
	description = models.TextField()
	keywords = models.TextField(null=True, blank=True)
	cvss_score = models.FloatField(null=True, blank=True)
	cvss_vector = models.CharField(max_length=255, null=True, blank=True)
	cvss_severity = models.CharField(max_length=50, null=True, blank=True)
	cwe = models.CharField(max_length=50, null=True, blank=True)
	references = models.TextField()

	def __str__(self):
		return self.cve_id

	def known_exploited(self):
		return ExploitedVulnerability.objects.filter(cve_id=self.cve_id).exists()

	def keywords_list(self):
		try:
			return json.loads(self.keywords)
		except Exception:
			return []

	class Meta:
		verbose_name = "NIST CVE"
		verbose_name_plural = "NIST CVEer"


class NewsFeed(models.Model):
	added_date = models.DateTimeField(auto_now_add=True)
	url = models.TextField(unique=True)
	title = models.TextField(null=True)
	summary = models.TextField(null=True)
	author = models.TextField(null=True)
	published = models.DateTimeField(null=True)

	def __str__(self):
		return self.title or self.url

	class Meta:
		verbose_name = "Nyhet"
		verbose_name_plural = "Nyheter"


class HaveIBeenPwnedBreaches(models.Model):
	name = models.CharField(max_length=100, db_index=True)
	title = models.CharField(max_length=100)
	domain = models.CharField(max_length=100)
	breach_date = models.DateField()
	added_date = models.DateTimeField()
	modified_date = models.DateTimeField()
	pwn_count = models.BigIntegerField()
	description = models.TextField()
	logo_path = models.URLField()
	data_classes = models.TextField()
	is_verified = models.BooleanField()
	is_fabricated = models.BooleanField()
	is_sensitive = models.BooleanField()
	is_retired = models.BooleanField()
	is_spam_list = models.BooleanField()
	is_malware = models.BooleanField()
	is_subscription_free = models.BooleanField()

	def __str__(self):
		return self.name

	def set_data_classes(self, data):
		self.data_classes = json.dumps(data)

	def get_data_classes(self):
		return json.loads(self.data_classes)

	class Meta:
		verbose_name = "HaveIBeenPwned breach"
		verbose_name_plural = "HaveIBeenPwned breaches"


class HaveIBeenPwnedBreachedAccounts(models.Model):
	email_address = models.CharField(max_length=150, db_index=True)
	breached_sites = models.TextField()
	comment = models.TextField(default=None, null=True)
	domain = models.CharField(max_length=150, null=True)

	def __str__(self):
		return self.email_address

	class Meta:
		verbose_name = "HaveIBeenPwned-konto"
		verbose_name_plural = "HaveIBeenPwned-kontoer"


class ScanStatus(models.Model):
	scan_type = models.CharField(max_length=200)
	status = models.CharField(max_length=10, choices=(("success", "Success"), ("error", "Error")))
	completed_at = models.DateTimeField(auto_now_add=True)
	details = models.TextField(blank=True, null=True)
	error_message = models.TextField(blank=True, null=True)

	def set_details(self, data):
		if isinstance(data, dict):
			self.details = json.dumps(data)
		else:
			raise ValueError("Only dictionaries are allowed for the details field.")

	def get_details(self):
		if self.details:
			return json.loads(self.details)
		return {}

	def save(self, *args, **kwargs):
		if isinstance(self.details, dict):
			self.details = json.dumps(self.details)
		super().save(*args, **kwargs)

	def __str__(self):
		return "%s %s" % (self.scan_type, self.status)

	class Meta:
		verbose_name = "Skannstatus"
		verbose_name_plural = "Skannstatus"


class ShodanScanResult(models.Model):
	ip_address = models.CharField(max_length=15, unique=True)
	port = models.CharField(max_length=15, null=True)
	transport = models.CharField(max_length=15, null=True)
	product = models.CharField(max_length=300, null=True)
	vulns = models.TextField(null=True)
	http_status = models.CharField(max_length=15, null=True)
	http_title = models.CharField(max_length=300, null=True)
	http_server = models.CharField(max_length=300, null=True)
	hostnames = models.TextField(null=True)
	data = models.TextField(null=True)
	cpe23 = models.TextField(null=True)
	info = models.TextField(null=True)
	json_data = models.JSONField(null=True)
	created_at = models.DateTimeField(auto_now_add=True)
	updated_at = models.DateTimeField(auto_now=True)
	comments = models.TextField(null=True)
	scan_timestamp = models.DateTimeField(null=True)

	def __str__(self):
		return self.ip_address

	def vulns_count(self):
		try:
			return len(json.loads(self.vulns))
		except Exception:
			return ""

	def hostnames_list(self):
		try:
			return json.loads(self.hostnames)
		except Exception:
			return []

	def http_status_display(self):
		lookup_table = {
			100: "Continue",
			101: "Switching Protocols",
			200: "OK",
			201: "Created",
			204: "No Content",
			301: "Moved Permanently",
			302: "Found",
			304: "Not Modified",
			400: "Bad Request",
			401: "Unauthorized",
			403: "Forbidden",
			404: "Not Found",
			500: "Internal Server Error",
			502: "Bad Gateway",
			503: "Service Unavailable",
		}
		try:
			status_code = int(self.http_status) if self.http_status else 0
			return lookup_table.get(status_code, "")
		except Exception:
			return ""

	class Meta:
		verbose_name = "Shodan-resultat"
		verbose_name_plural = "Shodan-resultater"


class ShodanComment(models.Model):
	shodan_result = models.OneToOneField(
		ShodanScanResult,
		on_delete=models.CASCADE,
		related_name="analyst_comment",
	)
	content = models.TextField()
	created_at = models.DateTimeField(auto_now_add=True)
	updated_at = models.DateTimeField(auto_now=True)

	def __str__(self):
		return "Kommentar %s" % self.shodan_result.ip_address

	class Meta:
		verbose_name = "Shodan-kommentar"
		verbose_name_plural = "Shodan-kommentarer"
