# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Allowlist sanitizer for RSS and HaveIBeenPwned HTML – those fields were rendered with |safe.
from html.parser import HTMLParser
from urllib.parse import urlparse

from django.utils.html import escape
from django.utils.safestring import mark_safe

ALLOWED_TAGS = frozenset(("p", "br", "a", "strong", "em", "b", "i", "ul", "ol", "li"))
VOID_TAGS = frozenset(("br",))
SKIP_TAGS = frozenset(("script", "style", "iframe", "object", "embed", "link", "meta"))


def safe_http_url(url):
	# 2026-12-30: Only absolute http/https URLs may become links.
	if not url:
		return ""
	candidate = str(url).strip()
	parsed = urlparse(candidate)
	if parsed.scheme in ("http", "https") and parsed.netloc:
		return candidate
	return ""


class _AllowlistSanitizer(HTMLParser):
	def __init__(self):
		super().__init__(convert_charrefs=True)
		self.parts = []
		self.skip_depth = 0
		self.open_tags = []

	def handle_starttag(self, tag, attrs):
		tag = tag.lower()
		if tag in SKIP_TAGS:
			self.skip_depth += 1
			return
		if self.skip_depth or tag not in ALLOWED_TAGS:
			return
		if tag in VOID_TAGS:
			self.parts.append("<br>")
			return
		if tag == "a":
			href = ""
			for name, value in attrs:
				if name.lower() == "href":
					href = safe_http_url(value)
					break
			if href:
				self.parts.append(
					'<a href="%s" target="_blank" rel="noopener noreferrer">' % escape(href)
				)
				self.open_tags.append("a")
			else:
				self.open_tags.append("")
			return
		self.parts.append("<%s>" % tag)
		self.open_tags.append(tag)

	def handle_endtag(self, tag):
		tag = tag.lower()
		if tag in SKIP_TAGS:
			if self.skip_depth:
				self.skip_depth -= 1
			return
		if self.skip_depth or tag not in ALLOWED_TAGS or tag in VOID_TAGS:
			return
		if tag not in self.open_tags:
			return
		while self.open_tags:
			opened = self.open_tags.pop()
			if opened:
				self.parts.append("</%s>" % opened)
			if opened == tag or (tag == "a" and opened == ""):
				break

	def handle_startendtag(self, tag, attrs):
		self.handle_starttag(tag, attrs)
		if tag.lower() not in VOID_TAGS:
			self.handle_endtag(tag)

	def handle_data(self, data):
		if self.skip_depth:
			return
		self.parts.append(escape(data))

	def handle_comment(self, data):
		return

	def close(self):
		super().close()
		while self.open_tags:
			opened = self.open_tags.pop()
			if opened:
				self.parts.append("</%s>" % opened)


def sanitize_untrusted_html(value):
	if not value:
		return ""
	parser = _AllowlistSanitizer()
	parser.feed(str(value))
	parser.close()
	return mark_safe("".join(parser.parts))
