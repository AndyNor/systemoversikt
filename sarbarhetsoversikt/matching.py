# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Precompile keyword regexes and bulk-update CVE keywords after matching.
# 2026-12-30: Match NIST CVEs against Kartoteket Programvare instead of copied Keyword tables.
import json
import re
from datetime import timedelta

from django.db.models import Q
from django.utils import timezone

from systemoversikt.models import Programvare

from .models import NistCve

REMATCH_BATCH_SIZE = 1000


def programvare_match_lists():
	programvare = list(
		Programvare.objects.filter(til_cveoversikt_og_nyheter=True)
		.values_list("programvarenavn", flat=True)
		.distinct()
	)
	programvarelev = list(
		Programvare.objects.filter(til_cveoversikt_og_nyheter=True)
		.filter(~Q(programvareleverandor=None))
		.values_list("programvareleverandor__leverandor_navn", flat=True)
		.distinct()
	)
	return programvare, programvarelev


def mark_words():
	programvare, programvarelev = programvare_match_lists()
	words = []
	for word in programvare + programvarelev:
		if word and word.strip():
			words.append(word.strip())
	return words


def _compiled_words(words):
	compiled = []
	seen = set()
	for word in words:
		if not word:
			continue
		normalized = word.lower()
		if normalized in seen:
			continue
		seen.add(normalized)
		compiled.append((normalized, re.compile(r"\b(%s)\b" % re.escape(word), flags=re.IGNORECASE)))
	return compiled


def match_cve_keywords(cve, keyword_list, programvarelev_list):
	return _match_cve_keywords(cve, _compiled_words(keyword_list), _compiled_words(programvarelev_list))


def _match_cve_keywords(cve, keyword_patterns, programvarelev_patterns):
	word_matches = set()
	description = (cve.description or "").replace("(", "").replace(")", "")
	source_identifier = (cve.source_identifier or "").replace("(", "").replace(")", "")
	for word, pattern in keyword_patterns:
		if pattern.search(description):
			word_matches.add(word)
	for word, pattern in programvarelev_patterns:
		if pattern.search(source_identifier):
			word_matches.add(word)
	return list(word_matches)


def rematch_nist_cves(days=None):
	programvare, programvarelev = programvare_match_lists()
	keyword_patterns = _compiled_words(programvare)
	programvarelev_patterns = _compiled_words(programvarelev)
	qs = NistCve.objects.all()
	if days is not None:
		qs = qs.filter(published_date__gte=timezone.now() - timedelta(days=days))
	updated = 0
	pending = []
	for cve in qs.iterator(chunk_size=REMATCH_BATCH_SIZE):
		word_matches = _match_cve_keywords(cve, keyword_patterns, programvarelev_patterns)
		new_keywords = json.dumps(word_matches) if word_matches else None
		if cve.keywords != new_keywords:
			cve.keywords = new_keywords
			pending.append(cve)
			updated += 1
		if len(pending) >= REMATCH_BATCH_SIZE:
			NistCve.objects.bulk_update(pending, ["keywords"], batch_size=REMATCH_BATCH_SIZE)
			pending = []
	if pending:
		NistCve.objects.bulk_update(pending, ["keywords"], batch_size=REMATCH_BATCH_SIZE)
	return updated
