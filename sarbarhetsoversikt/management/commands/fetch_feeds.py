# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Update IntegrasjonKonfigurasjon so RSS feeds appear on /admin/integrasjoner/status/.
# 2026-12-30: Fetch RSS/Atom news into NewsFeed.
from datetime import datetime
from time import mktime

import feedparser
import pytz
from django.core.management.base import BaseCommand
from django.utils import timezone

from sarbarhetsoversikt.integrasjon import fail_integrasjon, finish_integrasjon, start_integrasjon
from sarbarhetsoversikt.models import NewsFeed, ScanStatus

RSS_SOURCES = [
	{"name": "TheHackersNews", "url": "https://feeds.feedburner.com/TheHackersNews"},
	{"name": "Securityweek", "url": "https://www.securityweek.com/feed/"},
	{"name": "NCSC.gov.uk", "url": "https://www.ncsc.gov.uk/api/1/services/v1/report-rss-feed.xml"},
	{"name": "Digi.no", "url": "https://www.digi.no/rss"},
	{"name": "Bleepingcomputer", "url": "https://www.bleepingcomputer.com/feed/"},
]


class Command(BaseCommand):
	help = "Fetch and store RSS feeds"

	def handle(self, *args, **options):
		scan_type = "RSS feeds"
		scan_status = ScanStatus.objects.create(scan_type=scan_type, status="in_progress", details="{}")
		int_config, runtime_t0 = start_integrasjon(
			kodeord="rss_feeds",
			kilde="RSS",
			protokoll="RSS/Atom",
			informasjon="Sikkerhetsnyheter",
			url="",
			frekvens="Hver time",
			log_event_type="RSS news import",
			script_navn="fetch_feeds.py",
		)

		try:
			for rss_source in RSS_SOURCES:
				try:
					feed = feedparser.parse(rss_source["url"])
					if getattr(feed, "status", 200) == 200:
						for entry in feed.entries:
							published = None
							if getattr(entry, "published_parsed", None):
								published = timezone.make_aware(datetime.fromtimestamp(mktime(entry.published_parsed)), timezone=pytz.UTC)
							author = entry.author_detail.name if hasattr(entry, "author_detail") else None
							NewsFeed.objects.update_or_create(
								url=entry.id,
								defaults={
									"title": entry.title,
									"summary": getattr(entry, "summary", None),
									"author": author,
									"published": published,
								},
							)
					self.stdout.write("Successfully read %s" % rss_source)
				except Exception:
					self.stdout.write("Failed to read %s" % rss_source)

			scan_status.status = "success"
			scan_status.save()
			finish_integrasjon(
				int_config,
				runtime_t0,
				"RSS-feeder oppdatert. %s nyheter lagret." % NewsFeed.objects.count(),
				elementer=NewsFeed.objects.count(),
			)
		except Exception as e:
			scan_status.status = "error"
			scan_status.error_message = str(e)
			scan_status.save()
			fail_integrasjon(int_config, e)
			self.stdout.write(self.style.ERROR("Failed to read RSS: %s" % e))
