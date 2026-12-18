# -*- coding: utf-8 -*-
# Change log:
# 2026-12-18: Log label for eier persons → «Eier (personer)» (TEK 2026; Excel column key unchanged).
# 2026-12-18: Harden Systemid cleanup – strip broken HTML, canonicalize to int when possible.
# 2026-12-18: Speed up person matching – avoid SequenceMatcher against all users (Gunicorn timeout).
# 2026-12-18: Expand CSV-style single-cell rows (all columns in A) so Systemid is found.
# 2026-12-18: Strip HTML tags/entities from Excel cell text before apply/lookup.
# 2026-12-18: UDE Excel system import – update systems UDE forvalter via lokal_unik_nokkel.

"""Import System fields from an UDE catalogue Excel workbook."""

from __future__ import annotations

from dataclasses import dataclass, field
from difflib import SequenceMatcher
from html import unescape
import csv
import io
import re

from django.contrib.auth.models import User
from django.db import transaction
from django.utils.html import strip_tags

from systemoversikt.models import Ansvarlig, Leverandor, System, Virksomhet
from systemoversikt.object_change_log import format_m2m_diff, log_object_change


MAX_UPLOAD_BYTES = 15 * 1024 * 1024
FUZZY_NAME_THRESHOLD = 0.86
# 2026-12-18: Max length delta for last-name typo bucket (keeps fuzzy pool small).
_FUZZY_LAST_LEN_SLACK = 2

# Normalized header key → logical column id
_HEADER_ALIASES = {
	'systemid': 'systemid',
	'systembeskrivelse': 'systembeskrivelse',
	'systemeier': 'systemeier',
	'funksjonellsystemansvarlig': 'funksjonell',
	'teknisksystemansvarlig': 'teknisk',
	'systemleverandor': 'systemleverandor',
	'systemleverandør': 'systemleverandor',
	'driftsoperator': 'driftsoperator',
	'driftsoperatør': 'driftsoperator',
	'kommentar': 'kommentar',
	'egenutvikling': 'egenutvikling',
}

REQUIRED_HEADERS = ('systemid',)


class UdeSystemImportError(ValueError):
	pass


@dataclass
class RowResult:
	row_number: int
	systemid: str
	system: System | None = None
	status: str = 'skipped'  # changed | partial | skipped | error
	changes: list[str] = field(default_factory=list)
	messages: list[str] = field(default_factory=list)


@dataclass
class ImportReport:
	rows: list[RowResult] = field(default_factory=list)
	created_leverandorer: list[str] = field(default_factory=list)

	@property
	def changed_count(self) -> int:
		return sum(1 for r in self.rows if r.status == 'changed')

	@property
	def partial_count(self) -> int:
		return sum(1 for r in self.rows if r.status == 'partial')

	@property
	def error_count(self) -> int:
		return sum(1 for r in self.rows if r.status in ('error', 'skipped') and r.messages)

	@property
	def failed_rows(self) -> list[RowResult]:
		# 2026-12-18: End summary of rows that failed or had lookup/apply problems.
		failed = []
		for row in self.rows:
			if row.status in ('error', 'partial'):
				failed.append(row)
				continue
			if row.status == 'skipped' and row.messages:
				# Ignore pure no-op rows («Ingen endringer»).
				meaningful = [m for m in row.messages if m != 'Ingen endringer']
				if meaningful:
					failed.append(row)
		return failed


def _strip_html_messy(text: str) -> str:
	"""Strip complete and incomplete HTML tags/entities from cell text."""
	# 2026-12-18: Incomplete tags (e.g. <tr height="51" style="height:) survive strip_tags.
	text = unescape(text)
	text = re.sub(r'<[^>]*>?', ' ', text)
	text = strip_tags(text)
	text = text.replace('\xa0', ' ')
	text = re.sub(r'\s+', ' ', text).strip()
	return text


def _as_int_string(text: str) -> str | None:
	"""Return canonical int string if text is an integer (optionally with .0 / comma)."""
	compact = (text or '').strip().replace(' ', '')
	if not compact:
		return None
	if not re.fullmatch(r'\d+([.,]\d+)?', compact):
		return None
	try:
		num = float(compact.replace(',', '.'))
	except ValueError:
		return None
	if num != int(num):
		return None
	return str(int(num))


def _cell_text(value) -> str:
	if value is None:
		return ''
	if isinstance(value, bool):
		return ''
	if isinstance(value, int):
		return str(value)
	if isinstance(value, float) and value == int(value):
		return str(int(value))
	text = str(value).strip()
	# 2026-12-18: Drop pasted HTML (e.g. <p>…</p>, &nbsp;) before lookup/save.
	if '<' in text or '&' in text:
		text = _strip_html_messy(text)
	return text


def _normalize_systemid(value) -> str:
	"""Clean Systemid for lokal_unik_nokkel lookup; prefer canonical integer form."""
	# 2026-12-18: Mangled Excel/HTML cells often need int extraction to match UDE keys.
	if value is None or isinstance(value, bool):
		return ''
	if isinstance(value, int):
		return str(value)
	if isinstance(value, float):
		if value == int(value):
			return str(int(value))
		return str(value).strip()

	raw = str(value).strip()
	if not raw:
		return ''

	text = raw
	if '<' in text or '&' in text:
		text = _strip_html_messy(text)
	text = text.strip().strip('"').strip("'").strip()
	text = re.sub(r'\s+', ' ', text).strip()

	as_int = _as_int_string(text)
	if as_int is not None:
		return as_int

	# Short clean key (non-numeric lokal_unik_nokkel) – keep as-is.
	if text and len(text) <= 10 and '<' not in text:
		return text

	# Last resort: first standalone integer in the original cell (e.g. HTML/CSV junk).
	m = re.search(r'(?<!\d)(\d{1,10})(?!\d)', raw)
	if m:
		return str(int(m.group(1)))
	return text


def _normalize_header(raw) -> str:
	if raw is None:
		return ''
	text = str(raw).strip().strip('"').strip("'").strip()
	text = text.lower()
	text = text.replace('ø', 'o').replace('æ', 'ae').replace('å', 'a')
	return re.sub(r'[^a-z0-9]+', '', text)


def _nonempty_cells(row) -> list:
	if row is None:
		return []
	return [c for c in row if c is not None and str(c).strip() != '']


def _looks_like_csv_line(text: str) -> bool:
	# 2026-12-18: Detect catalogue exports pasted/saved with all columns in one cell.
	if not text or ',' not in text:
		return False
	lower = text.lower()
	return 'systemid' in lower or '"' in text


def _parse_csv_line(text: str) -> tuple:
	reader = csv.reader(io.StringIO(text))
	try:
		parsed = next(reader)
	except StopIteration:
		return (text,)
	return tuple(parsed)


def _expand_row_cells(row) -> tuple:
	"""Return row values; split CSV-style content when the sheet has one wide column A."""
	if row is None:
		return ()
	cells = tuple(row)
	nonempty = _nonempty_cells(cells)
	if len(nonempty) == 1 and _looks_like_csv_line(str(nonempty[0])):
		return _parse_csv_line(str(nonempty[0]).strip())
	# Strip surrounding quotes on each cell (Excel sometimes keeps them).
	cleaned = []
	for cell in cells:
		if cell is None:
			cleaned.append(None)
			continue
		if isinstance(cell, str):
			cleaned.append(cell.strip().strip('"').strip("'"))
		else:
			cleaned.append(cell)
	return tuple(cleaned)


def _header_map(header_row) -> dict[str, int]:
	mapping = {}
	for idx, raw in enumerate(header_row):
		key = _normalize_header(raw)
		if not key:
			continue
		logical = _HEADER_ALIASES.get(key)
		if logical and logical not in mapping:
			mapping[logical] = idx
	return mapping


def _header_labels_for_error(header_row) -> str:
	labels = []
	for cell in header_row:
		text = _cell_text(cell) if cell is not None else ''
		if text:
			labels.append(text)
	return ', '.join(labels) if labels else '(ingen)'


def _normalize_name(value: str) -> str:
	text = (value or '').strip().lower()
	text = text.replace('\u00a0', ' ')
	text = re.sub(r'[^\w\s\-]', ' ', text, flags=re.UNICODE)
	text = re.sub(r'\s+', ' ', text).strip()
	return text


def _name_tokens(value: str) -> list[str]:
	return [t for t in _normalize_name(value).split(' ') if t]


def _person_full_name(user: User) -> str:
	return ('%s %s' % (user.first_name or '', user.last_name or '')).strip()


def _split_multi(value: str) -> list[str]:
	text = (value or '').strip()
	if not text:
		return []
	parts = re.split(r'[;,]', text)
	return [p.strip() for p in parts if p.strip()]


def _parse_egenutviklet(value: str):
	"""Empty → None (no change). 'nei' → False. Everything else → True."""
	text = (value or '').strip()
	if not text:
		return None
	normalized = re.sub(r'\s+', ' ', text).strip().lower()
	if normalized == 'nei':
		return False
	return True


def _format_bool_no(value: bool) -> str:
	return 'Ja' if value else 'Nei'


def _scalar_diff(label: str, old, new) -> str:
	old_s = '–' if old in (None, '') else str(old)
	new_s = '–' if new in (None, '') else str(new)
	if old_s == new_s:
		return ''
	return '%s: «%s» → «%s»' % (label, old_s, new_s)


@dataclass
class PersonCandidateIndex:
	"""Indexed active users for fast exact + bounded fuzzy name matching."""

	# 2026-12-18: Indexes avoid O(users × names) SequenceMatcher during UDE import.
	by_full: dict[str, list[User]] = field(default_factory=dict)
	by_token: dict[str, list[tuple[User, str, list[str]]]] = field(default_factory=dict)
	by_initials: dict[tuple[str, str], list[tuple[User, str, list[str]]]] = field(default_factory=dict)


def _build_person_candidates(virksomhet: Virksomhet | None = None) -> PersonCandidateIndex:
	# Match against active users; Ansvarlig is created on successful match if missing.
	qs = User.objects.filter(is_active=True).select_related('profile')
	if virksomhet is not None:
		qs = qs.filter(profile__virksomhet=virksomhet)
	index = PersonCandidateIndex()
	for user in qs:
		full = _normalize_name(_person_full_name(user))
		if not full:
			continue
		toks = _name_tokens(full)
		entry = (user, full, toks)
		index.by_full.setdefault(full, []).append(user)
		for tok in set(toks):
			index.by_token.setdefault(tok, []).append(entry)
		if toks:
			initials = (toks[0][0], toks[-1][0])
			index.by_initials.setdefault(initials, []).append(entry)
	return index


def _fuzzy_candidate_pool(
	q_tokens: list[str],
	index: PersonCandidateIndex,
) -> list[tuple[User, str, list[str]]]:
	"""Small subset of users worth running heuristics / SequenceMatcher against."""
	pool: dict[int, tuple[User, str, list[str]]] = {}
	for tok in q_tokens:
		for entry in index.by_token.get(tok, ()):
			pool[entry[0].pk] = entry
	# Typo rescue when no shared exact token (e.g. Nordmann ↔ Nordman).
	if q_tokens:
		initials = (q_tokens[0][0], q_tokens[-1][0])
		q_last = q_tokens[-1]
		for entry in index.by_initials.get(initials, ()):
			toks = entry[2]
			if not toks:
				continue
			if abs(len(toks[-1]) - len(q_last)) > _FUZZY_LAST_LEN_SLACK:
				continue
			pool[entry[0].pk] = entry
	return list(pool.values())


def _ansvarlig_for_user(user: User) -> Ansvarlig:
	ansvarlig, _created = Ansvarlig.objects.get_or_create(brukernavn=user)
	return ansvarlig


def match_person_by_name(
	query_name: str,
	candidates: PersonCandidateIndex,
) -> tuple[Ansvarlig | None, str | None]:
	"""Return (ansvarlig, warning_note) or (None, error_message)."""
	q_norm = _normalize_name(query_name)
	q_tokens = _name_tokens(query_name)
	if not q_tokens:
		return None, 'tomt personnavn'

	def _label(u: User) -> str:
		return _person_full_name(u) or u.username

	exact = list(candidates.by_full.get(q_norm, ()))
	if len(exact) == 1:
		return _ansvarlig_for_user(exact[0]), None
	if len(exact) > 1:
		labels = ', '.join(_label(u) for u in exact[:5])
		return None, 'tvetydig treff for «%s»: %s' % (query_name, labels)

	scored: list[tuple[float, User]] = []
	q_token_set = set(q_tokens)
	fl_q = '%s %s' % (q_tokens[0], q_tokens[-1]) if len(q_tokens) >= 2 else q_norm

	for user, full, toks in _fuzzy_candidate_pool(q_tokens, candidates):
		score = 0.0
		tok_set = set(toks)
		if len(q_tokens) >= 2 and len(toks) >= 2 and q_tokens[0] == toks[0] and q_tokens[-1] == toks[-1]:
			score = max(score, 0.97)
		elif q_tokens and q_token_set.issubset(tok_set):
			score = max(score, 0.94)
		elif toks and tok_set.issubset(q_token_set) and len(toks) >= 2:
			score = max(score, 0.92)

		# 2026-12-18: Prefer cheap first+last ratio; full-name only if still below threshold.
		if score < FUZZY_NAME_THRESHOLD:
			ratio = 0.0
			if len(q_tokens) >= 2 and len(toks) >= 2:
				fl_p = '%s %s' % (toks[0], toks[-1])
				ratio = SequenceMatcher(None, fl_q, fl_p).ratio()
			if ratio < FUZZY_NAME_THRESHOLD:
				ratio = max(ratio, SequenceMatcher(None, q_norm, full).ratio())
			if ratio >= FUZZY_NAME_THRESHOLD:
				score = max(score, ratio)

		if score >= FUZZY_NAME_THRESHOLD:
			scored.append((score, user))

	if not scored:
		return None, 'fant ikke person «%s»' % query_name

	scored.sort(key=lambda item: item[0], reverse=True)
	best_score, best = scored[0]
	close = [u for s, u in scored if s >= best_score - 0.02]
	unique = {u.pk: u for u in close}
	if len(unique) > 1:
		labels = ', '.join(_label(u) for u in list(unique.values())[:5])
		return None, 'tvetydig treff for «%s»: %s' % (query_name, labels)

	ansvarlig = _ansvarlig_for_user(best)
	note = None
	if best_score < 0.99:
		note = 'fuzzy-match «%s» → %s (%.0f%%)' % (query_name, ansvarlig, best_score * 100)
	return ansvarlig, note


def _get_or_create_leverandor(name: str) -> tuple[Leverandor, bool]:
	cleaned = (name or '').strip()
	if not cleaned:
		raise ValueError('tomt leverandørnavn')
	existing = Leverandor.objects.filter(leverandor_navn__iexact=cleaned).first()
	if existing:
		return existing, False
	return Leverandor.objects.create(leverandor_navn=cleaned), True


def _row_value(row, headers: dict[str, int], key: str) -> str:
	idx = headers.get(key)
	if idx is None or idx >= len(row):
		return ''
	return _cell_text(row[idx])


def import_ude_workbook(upload, user, ude: Virksomhet) -> ImportReport:
	"""Parse Excel and apply allowed updates. Caller must enforce UDE + permissions gate."""
	from openpyxl import load_workbook
	from systemoversikt.views import user_can_change_system

	if hasattr(upload, 'size') and upload.size and upload.size > MAX_UPLOAD_BYTES:
		raise UdeSystemImportError('Filen er for stor (maks 15 MB).')

	try:
		wb = load_workbook(upload, data_only=True, read_only=True)
	except Exception as exc:
		raise UdeSystemImportError('Kunne ikke lese Excel-filen: %s' % exc) from exc

	# 2026-12-18: Prefer sheet whose first row has Systemid; allow extra columns / CSV-in-A.
	header_row = None
	headers = None
	rows_iter = None
	last_labels = '(ingen)'
	for sheet_name in wb.sheetnames:
		ws = wb[sheet_name]
		candidate_iter = ws.iter_rows(values_only=True)
		try:
			raw_header = next(candidate_iter)
		except StopIteration:
			continue
		expanded = _expand_row_cells(raw_header)
		mapped = _header_map(expanded)
		last_labels = _header_labels_for_error(expanded)
		if 'systemid' in mapped:
			header_row = expanded
			headers = mapped
			rows_iter = candidate_iter
			break

	if headers is None or rows_iter is None:
		raise UdeSystemImportError(
			'Mangler obligatorisk kolonne: Systemid. Fant kolonner: %s'
			% last_labels
		)

	ude_candidates = _build_person_candidates(ude)
	all_candidates = _build_person_candidates(None)
	# 2026-12-18: Same person names repeat across rows – cache match results per index.
	match_cache: dict[tuple[int, str], tuple[Ansvarlig | None, str | None]] = {}

	def _cached_match(name: str, index: PersonCandidateIndex):
		key = (id(index), _normalize_name(name))
		if key not in match_cache:
			match_cache[key] = match_person_by_name(name, index)
		return match_cache[key]

	report = ImportReport()

	for excel_row_number, raw_row in enumerate(rows_iter, start=2):
		row = _expand_row_cells(raw_row)
		if not row or all(c is None or str(c).strip() == '' for c in row):
			continue

		# 2026-12-18: Systemid from raw cell – strip HTML junk and canonicalize ints.
		systemid_idx = headers.get('systemid')
		raw_systemid = row[systemid_idx] if systemid_idx is not None and systemid_idx < len(row) else None
		systemid = _normalize_systemid(raw_systemid)
		result = RowResult(row_number=excel_row_number, systemid=systemid or '(tom)')

		if not systemid:
			result.status = 'error'
			result.messages.append('Mangler Systemid')
			report.rows.append(result)
			continue

		# lokal_unik_nokkel is not unique – scope to UDE-forvaltede systemer.
		systems = list(
			System.objects.filter(
				lokal_unik_nokkel__iexact=systemid,
				systemforvalter=ude,
			).prefetch_related(
				'systemeier_kontaktpersoner_referanse',
				'systemforvalter_kontaktpersoner_referanse',
				'systemleverandor',
				'basisdriftleverandor',
				'applikasjonsdriftleverandor',
			)
		)
		if not systems:
			# Exists but not UDE-forvalter?
			any_match = System.objects.filter(lokal_unik_nokkel__iexact=systemid).first()
			result.status = 'error'
			if any_match:
				result.messages.append(
					'System med lokal unik nøkkel «%s» finnes, men UDE er ikke organisatorisk systemforvalter'
					% systemid
				)
			else:
				result.messages.append('Fant ikke system med lokal unik nøkkel «%s»' % systemid)
			report.rows.append(result)
			continue

		if len(systems) > 1:
			result.status = 'error'
			result.messages.append(
				'Flere systemer med lokal unik nøkkel «%s» (UDE-forvaltet): %s'
				% (systemid, ', '.join(str(s.pk) for s in systems))
			)
			report.rows.append(result)
			continue

		system = systems[0]
		result.system = system

		if not user_can_change_system(user, system):
			result.status = 'error'
			result.messages.append('Du har ikke rettigheter til å endre %s' % system)
			report.rows.append(result)
			continue

		diff_parts: list[str] = []
		field_warnings: list[str] = []
		had_field_error = False

		try:
			with transaction.atomic():
				# Systembeskrivelse
				beskrivelse = _row_value(row, headers, 'systembeskrivelse')
				if beskrivelse:
					part = _scalar_diff('Systembeskrivelse', system.systembeskrivelse, beskrivelse)
					if part:
						system.systembeskrivelse = beskrivelse
						diff_parts.append(part)

				# Kommentar
				kommentar = _row_value(row, headers, 'kommentar')
				if kommentar:
					part = _scalar_diff('Kommentar', system.kommentar, kommentar)
					if part:
						system.kommentar = kommentar
						diff_parts.append(part)

				# Egenutvikling
				egen_raw = _row_value(row, headers, 'egenutvikling')
				egen_val = _parse_egenutviklet(egen_raw)
				if egen_val is not None:
					part = _scalar_diff(
						'Er egenutviklet?',
						_format_bool_no(bool(system.er_egenutviklet)),
						_format_bool_no(egen_val),
					)
					if part:
						system.er_egenutviklet = egen_val
						diff_parts.append(part)

				# Eier (personer) – additive, alle virksomheter (Excel column still «Systemeier»)
				eier_raw = _row_value(row, headers, 'systemeier')
				if eier_raw:
					old_items = list(system.systemeier_kontaktpersoner_referanse.all())
					for name in _split_multi(eier_raw):
						ansvarlig, note = _cached_match(name, all_candidates)
						if ansvarlig is None:
							field_warnings.append('Eier: %s' % note)
							had_field_error = True
							continue
						if note:
							field_warnings.append(note)
						system.systemeier_kontaktpersoner_referanse.add(ansvarlig)
					new_items = list(system.systemeier_kontaktpersoner_referanse.all())
					part = format_m2m_diff('Eier (personer)', old_items, new_items)
					if part:
						diff_parts.append(part)

				# Funksjonell + Teknisk → Systemforvalter (personer), UDE only, additive
				forvalter_names = []
				for key, label in (
					('funksjonell', 'Funksjonell systemansvarlig'),
					('teknisk', 'Teknisk systemansvarlig'),
				):
					raw = _row_value(row, headers, key)
					if raw:
						for name in _split_multi(raw):
							forvalter_names.append((name, label))

				if forvalter_names:
					old_items = list(system.systemforvalter_kontaktpersoner_referanse.all())
					for name, label in forvalter_names:
						ansvarlig, note = _cached_match(name, ude_candidates)
						if ansvarlig is None:
							field_warnings.append('%s: %s' % (label, note))
							had_field_error = True
							continue
						if note:
							field_warnings.append('%s: %s' % (label, note))
						system.systemforvalter_kontaktpersoner_referanse.add(ansvarlig)
					new_items = list(system.systemforvalter_kontaktpersoner_referanse.all())
					part = format_m2m_diff('Systemforvalter (personer)', old_items, new_items)
					if part:
						diff_parts.append(part)

				# Systemleverandør
				lev_raw = _row_value(row, headers, 'systemleverandor')
				if lev_raw:
					old_items = list(system.systemleverandor.all())
					for name in _split_multi(lev_raw):
						try:
							lev, created = _get_or_create_leverandor(name)
						except Exception as exc:
							field_warnings.append('Systemleverandør «%s»: %s' % (name, exc))
							had_field_error = True
							continue
						if created:
							report.created_leverandorer.append(lev.leverandor_navn)
							field_warnings.append('Opprettet leverandør «%s»' % lev.leverandor_navn)
						system.systemleverandor.add(lev)
					new_items = list(system.systemleverandor.all())
					part = format_m2m_diff('Programvareleverandør', old_items, new_items)
					if part:
						diff_parts.append(part)

				# Driftsoperatør → basis + applikasjonsdrift
				drift_raw = _row_value(row, headers, 'driftsoperator')
				if drift_raw:
					old_basis = list(system.basisdriftleverandor.all())
					old_app = list(system.applikasjonsdriftleverandor.all())
					for name in _split_multi(drift_raw):
						try:
							lev, created = _get_or_create_leverandor(name)
						except Exception as exc:
							field_warnings.append('Driftsoperatør «%s»: %s' % (name, exc))
							had_field_error = True
							continue
						if created:
							report.created_leverandorer.append(lev.leverandor_navn)
							field_warnings.append('Opprettet leverandør «%s»' % lev.leverandor_navn)
						system.basisdriftleverandor.add(lev)
						system.applikasjonsdriftleverandor.add(lev)
					new_basis = list(system.basisdriftleverandor.all())
					new_app = list(system.applikasjonsdriftleverandor.all())
					part = format_m2m_diff('Basisdriftleverandør', old_basis, new_basis)
					if part:
						diff_parts.append(part)
					part = format_m2m_diff('Applikasjonsdriftsleverandør', old_app, new_app)
					if part:
						diff_parts.append(part)

				if diff_parts:
					system.save()
					log_object_change(
						user,
						system,
						'UDE systemimport: %s' % '; '.join(diff_parts),
					)
					result.changes = diff_parts
					result.status = 'partial' if had_field_error else 'changed'
				elif had_field_error:
					result.status = 'partial'
					result.messages.append('Ingen felter ble endret (oppslagsfeil)')
				else:
					result.status = 'skipped'
					result.messages.append('Ingen endringer')

				result.messages.extend(field_warnings)

		except Exception as exc:
			result.status = 'error'
			result.messages.append('Feilet: %s' % exc)

		report.rows.append(result)

	return report
