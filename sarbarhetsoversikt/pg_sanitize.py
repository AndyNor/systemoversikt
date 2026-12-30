# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Strip NUL bytes that PostgreSQL text/jsonb cannot store.
# Shodan banners can contain binary data such as Exif metadata.


def strip_nul(value):
	if isinstance(value, str):
		return value.replace("\x00", "")
	if isinstance(value, dict):
		cleaned = {}
		for key, item in value.items():
			cleaned_key = strip_nul(key) if isinstance(key, str) else key
			cleaned[cleaned_key] = strip_nul(item)
		return cleaned
	if isinstance(value, list):
		return [strip_nul(item) for item in value]
	if isinstance(value, tuple):
		return tuple(strip_nul(item) for item in value)
	return value


def clip_text(value, max_length=None):
	value = strip_nul(value)
	if value is None:
		return None
	if not isinstance(value, str):
		value = str(value)
	if max_length is not None and len(value) > max_length:
		return value[:max_length]
	return value
