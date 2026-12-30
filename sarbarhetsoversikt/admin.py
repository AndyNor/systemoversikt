# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Admin for merged vulntracker models.
from django.contrib import admin

from .models import (
	HaveIBeenPwnedBreachedAccounts,
	HaveIBeenPwnedBreaches,
	NewsFeed,
	NistCve,
	ScanStatus,
	ShodanComment,
	ShodanScanResult,
)


@admin.register(NistCve)
class NistCveAdmin(admin.ModelAdmin):
	list_display = ("cve_id", "cvss_score", "cvss_severity", "published_date", "vuln_status")
	search_fields = ("cve_id", "description", "keywords")


@admin.register(NewsFeed)
class NewsFeedAdmin(admin.ModelAdmin):
	list_display = ("title", "published", "author")
	search_fields = ("title", "summary", "url")


@admin.register(ShodanScanResult)
class ShodanScanResultAdmin(admin.ModelAdmin):
	list_display = ("ip_address", "port", "product", "scan_timestamp")
	search_fields = ("ip_address", "product", "http_title")


@admin.register(ShodanComment)
class ShodanCommentAdmin(admin.ModelAdmin):
	list_display = ("shodan_result", "updated_at")
	search_fields = ("content", "shodan_result__ip_address")


@admin.register(HaveIBeenPwnedBreaches)
class HaveIBeenPwnedBreachesAdmin(admin.ModelAdmin):
	list_display = ("name", "domain", "breach_date", "added_date", "pwn_count")
	search_fields = ("name", "title", "domain")


@admin.register(HaveIBeenPwnedBreachedAccounts)
class HaveIBeenPwnedBreachedAccountsAdmin(admin.ModelAdmin):
	list_display = ("email_address", "domain")
	search_fields = ("email_address", "domain")


@admin.register(ScanStatus)
class ScanStatusAdmin(admin.ModelAdmin):
	list_display = ("scan_type", "status", "completed_at")
	list_filter = ("scan_type", "status")
