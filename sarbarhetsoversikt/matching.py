# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Match NIST CVEs against Kartoteket Programvare instead of copied Keyword tables.
import json
import re
from datetime import timedelta

from django.db.models import Q
from django.utils import timezone

from systemoversikt.models import Programvare

from .models import NistCve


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


def _whole_word_search(word):
	return re.compile(r"\b(%s)\b" % re.escape(word), flags=re.IGNORECASE).search


def match_cve_keywords(cve, keyword_list, programvarelev_list):
	word_matches = set()
	description = (cve.description or "").replace("(", "").replace(")", "")
	source_identifier = (cve.source_identifier or "").replace("(", "").replace(")", "")
	for word in keyword_list:
		if word and _whole_word_search(word)(description):
			word_matches.add(word.lower())
	for word in programvarelev_list:
		if word and _whole_word_search(word)(source_identifier):
			word_matches.add(word.lower())
	return list(word_matches)


def rematch_nist_cves(days=None):
	programvare, programvarelev = programvare_match_lists()
	keyword_list = [word.lower() for word in programvare if word]
	programvarelev_list = [word.lower() for word in programvarelev if word]
	qs = NistCve.objects.all()
	if days is not None:
		qs = qs.filter(published_date__gte=timezone.now() - timedelta(days=days))
	updated = 0
	for cve in qs.iterator():
		word_matches = match_cve_keywords(cve, keyword_list, programvarelev_list)
		new_keywords = json.dumps(word_matches) if word_matches else None
		if cve.keywords != new_keywords:
			cve.keywords = new_keywords
			cve.save(update_fields=["keywords"])
			updated += 1
	return updated
