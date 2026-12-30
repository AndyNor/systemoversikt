# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Sanitize RSS/HIBP HTML and allow only http/https news links.
# 2026-12-30: CSS class for coloured CVSS criticality tags.
# 2026-12-30: CVSS criticality labels for NIST CVE pages.
from django import template

from sarbarhetsoversikt.html_sanitize import safe_http_url, sanitize_untrusted_html

register = template.Library()


@register.filter
def sanitize_html(value):
	return sanitize_untrusted_html(value)


@register.filter
def safe_external_url(value):
	return safe_http_url(value)


@register.filter
def get_criticality_level(cve):
	if not cve or cve.cvss_score is None:
		return "Unknown"
	score = cve.cvss_score
	if score >= 9.0:
		return "Critical"
	if 7.5 <= score < 9.0:
		return "High"
	if 5.0 <= score < 7.5:
		return "Medium"
	if 2.5 <= score < 5.0:
		return "Low"
	return "Informational"
