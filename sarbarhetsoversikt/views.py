# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Pass required_permissions and page-specific scan status – footer and status line match Kartoteket.
# 2026-12-30: Pages moved from vulntracker; require view_qualysvuln.
import datetime
import json

from django.db.models import Q
from django.http import HttpResponseRedirect
from django.shortcuts import get_object_or_404, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from systemoversikt.auto_oidc import render_access_denied
from systemoversikt.iplookup import format_iplookup_html, lookup_ip_cmdb
from systemoversikt.models import ExploitedVulnerability
from systemoversikt.views import formater_permissions

from .matching import mark_words
from .models import (
	HaveIBeenPwnedBreachedAccounts,
	HaveIBeenPwnedBreaches,
	NewsFeed,
	NistCve,
	ScanStatus,
	ShodanComment,
	ShodanScanResult,
)

REQUIRED_PERMISSIONS = ["systemoversikt.view_qualysvuln"]
SCAN_NIST = ("NIST CVEs",)
SCAN_CISA = ("CISA exploited",)
SCAN_FEEDS = ("RSS feeds",)
SCAN_SHODAN = ("Shodan", "Kartoteket iplookup")
SCAN_HIBP = ("HaveIBeenPwned",)


def _deny_unless_analyst(request):
	if not any(map(request.user.has_perm, REQUIRED_PERMISSIONS)):
		return render_access_denied(request, REQUIRED_PERMISSIONS)
	return None


def _page_context(**kwargs):
	# 2026-12-30: Footer reads required_permissions; missing context showed "Ingen tilgangsstyring".
	context = {"required_permissions": formater_permissions(REQUIRED_PERMISSIONS)}
	context.update(kwargs)
	return context


def fetch_scan_info(*scan_types):
	# 2026-12-30: Each page shows only its own job status.
	recent_scans = []
	for scan_type in scan_types:
		recent = ScanStatus.objects.filter(scan_type=scan_type).order_by("-completed_at").first()
		if recent:
			recent_scans.append(recent)
	return recent_scans


def _cve_days(number_days, cvss_limit, keywords_present):
	days = []
	exploited_ids = set(ExploitedVulnerability.objects.values_list("cve_id", flat=True))
	for day in range(number_days):
		current_datetime = timezone.now() - datetime.timedelta(days=day)
		current_date = current_datetime.date()
		day_cves = NistCve.objects.filter(published_date__date=current_date)
		day_cves = day_cves.filter(cvss_score__gte=cvss_limit)
		if keywords_present:
			day_cves = day_cves.exclude(keywords=None)
		else:
			day_cves = day_cves.filter(keywords=None)
		day_cves = day_cves.order_by("-cvss_score")
		cve_list = list(day_cves)
		for cve in cve_list:
			cve.is_known_exploited = cve.cve_id in exploited_ids
		days.append({"datetime": current_date, "cves": cve_list})
	return days


def cve(request):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	cvss_limit = 6.5
	cvss_critical_limit = 9.8
	number_days = 7
	return render(request, "sarbarhetsoversikt/cve.html", _page_context(
		days=_cve_days(number_days, cvss_limit, True),
		number_days=number_days,
		cvss_limit=cvss_limit,
		cvss_critical_limit=cvss_critical_limit,
		scan_status=fetch_scan_info(*SCAN_NIST),
		heading="cve",
		mark_words=mark_words(),
	))


def cve_without(request):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	cvss_limit = 5.0
	number_days = 7
	return render(request, "sarbarhetsoversikt/cve.html", _page_context(
		days=_cve_days(number_days, cvss_limit, False),
		number_days=number_days,
		cvss_limit=cvss_limit,
		scan_status=fetch_scan_info(*SCAN_NIST),
		heading="cve_without",
	))


def cisa_known(request):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	number_days = 42
	days = []
	nist_by_id = {
		cve.cve_id: cve
		for cve in NistCve.objects.filter(
			cve_id__in=ExploitedVulnerability.objects.filter(
				date_added__gte=(timezone.now() - datetime.timedelta(days=number_days)).date()
			).values_list("cve_id", flat=True)
		)
	}
	for day in range(number_days):
		current_datetime = timezone.now() - datetime.timedelta(days=day)
		current_date = current_datetime.date()
		day_rows = list(ExploitedVulnerability.objects.filter(date_added=current_date))
		for row in day_rows:
			row.nist_cve = nist_by_id.get(row.cve_id)
		days.append({"datetime": current_date, "known_exploited": day_rows})
	return render(request, "sarbarhetsoversikt/cisa_known.html", _page_context(
		days=days,
		number_days=number_days,
		scan_status=fetch_scan_info(*SCAN_CISA),
		mark_words=mark_words(),
	))


def news(request):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	from .management.commands.fetch_feeds import RSS_SOURCES
	number_days = 7
	days = []
	words = [word.lower() for word in mark_words()]
	for day in range(number_days):
		current_datetime = timezone.now() - datetime.timedelta(days=day)
		current_date = current_datetime.date()
		day_news = list(NewsFeed.objects.filter(published__date=current_date).order_by("-published"))
		for article in day_news:
			haystack = ("%s %s" % (article.title or "", article.summary or "")).lower()
			article.matched_keywords = [word for word in words if word and word in haystack]
		days.append({"datetime": current_date, "news": day_news})
	return render(request, "sarbarhetsoversikt/news.html", _page_context(
		mark_words=mark_words(),
		days=days,
		number_days=number_days,
		scan_status=fetch_scan_info(*SCAN_FEEDS),
		sources=RSS_SOURCES,
	))


def _shodan_results(stale):
	recent_days = 14
	tidsgrense = timezone.now() - datetime.timedelta(days=recent_days)
	results = ShodanScanResult.objects.exclude(port=None)
	if stale:
		results = results.filter(Q(scan_timestamp__lt=tidsgrense)).order_by("-created_at")
	else:
		results = results.filter(Q(scan_timestamp__gte=tidsgrense)).order_by("-created_at")
	results = list(results.select_related("analyst_comment"))
	for result in results:
		try:
			comment = result.analyst_comment
		except ShodanComment.DoesNotExist:
			comment = None
		result.comment_content = comment.content if comment else ""
		lookup = lookup_ip_cmdb(result.ip_address, result.port or "", mark_exposed=False)
		result.kartoteket_html = format_iplookup_html(lookup)
	return recent_days, results


def shodan(request):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	recent_days, results = _shodan_results(False)
	return render(request, "sarbarhetsoversikt/shodan_results.html", _page_context(
		recent_days=recent_days,
		stale=False,
		results=results,
		stats={"total_ips": len(results)},
		scan_status=fetch_scan_info(*SCAN_SHODAN),
	))


def shodan_stale(request):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	recent_days, results = _shodan_results(True)
	return render(request, "sarbarhetsoversikt/shodan_results.html", _page_context(
		recent_days=recent_days,
		stale=True,
		results=results,
		stats={"total_ips": len(results)},
		scan_status=fetch_scan_info(*SCAN_SHODAN),
	))


@require_POST
def add_comment(request):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	object_id = request.POST.get("result_id")
	comment_content = request.POST.get("comment_content", "")
	result = get_object_or_404(ShodanScanResult, pk=object_id)
	ShodanComment.objects.update_or_create(
		shodan_result=result,
		defaults={"content": comment_content},
	)
	return HttpResponseRedirect(request.META.get("HTTP_REFERER") or "/")


def _users_for_breach(breach, osloskolen):
	accounts = HaveIBeenPwnedBreachedAccounts.objects.filter(breached_sites__contains=breach.name)
	if osloskolen:
		accounts = accounts.filter(email_address__icontains="osloskolen.no")
	else:
		accounts = accounts.exclude(email_address__icontains="osloskolen.no")
	return [account.email_address for account in accounts]


def haveibeenpwned_breaches(request):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	count_recent = 40
	breaches_list = list(HaveIBeenPwnedBreaches.objects.all().order_by("-added_date")[:count_recent])
	for breach in breaches_list:
		breach.breached_users = _users_for_breach(breach, False)
		breach.breached_users_osloskolen = _users_for_breach(breach, True)
	return render(request, "sarbarhetsoversikt/haveibeenpwned.html", _page_context(
		breaches=breaches_list,
		count_recent=count_recent,
		scan_status=fetch_scan_info(*SCAN_HIBP),
	))


def get_breaches_for_user(request, email):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	breached_accounts = HaveIBeenPwnedBreachedAccounts.objects.filter(email_address=email)
	breached_sites_names = []
	for account in breached_accounts:
		try:
			breached_sites_names.extend(json.loads(account.breached_sites))
		except Exception:
			pass
	breaches = HaveIBeenPwnedBreaches.objects.filter(name__in=breached_sites_names).distinct()
	breaches_list = list(breaches)
	for breach in breaches_list:
		breach.breached_users = _users_for_breach(breach, False)
		breach.breached_users_osloskolen = _users_for_breach(breach, True)
	return render(request, "sarbarhetsoversikt/haveibeenpwned.html", _page_context(
		breaches=breaches_list,
		breached_user=email,
		count_recent=len(breaches_list),
		scan_status=fetch_scan_info(*SCAN_HIBP),
	))


def breached_users_list(request, breach_name):
	denied = _deny_unless_analyst(request)
	if denied:
		return denied
	display_filter = request.GET.get("filter", "")
	breach = get_object_or_404(HaveIBeenPwnedBreaches, name=breach_name)
	breached_accounts = HaveIBeenPwnedBreachedAccounts.objects.filter(breached_sites__contains=breach.name)
	if display_filter == "oslofelles":
		users = [account.email_address for account in breached_accounts if "osloskolen.no" not in account.email_address]
	elif display_filter == "osloskolen":
		users = [account.email_address for account in breached_accounts if "osloskolen.no" in account.email_address]
	else:
		users = [account.email_address for account in breached_accounts]

	section_map = {}
	for user in users:
		if "@" not in user:
			continue
		full_domain = user.split("@")[1]
		visual_name = full_domain.replace(".no", "").replace(".oslo.kommune", "")
		if len(visual_name) == 3:
			visual_name = visual_name.upper()
		else:
			visual_name = visual_name.capitalize()
		section_map[visual_name] = full_domain
	sorted_section_map = dict(sorted(section_map.items(), key=lambda item: item[0]))
	return render(request, "sarbarhetsoversikt/haveibeenpwned_breach.html", _page_context(
		breach=breach,
		users=users,
		sections=sorted_section_map,
	))
