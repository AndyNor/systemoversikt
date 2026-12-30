# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Standalone export of live vulntracker SQLite tables. Copy this script to the vulntracker server.
# Dump files contain HIBP e-mail addresses and must not be committed to Git.
"""
Export the five live vulntracker modules from SQLite to a JSON file.

Examples:
  python export_vulntracker_data.py --sqlite db.sqlite3 --out vulntracker_export.json
  python export_vulntracker_data.py --sqlite /var/web/VulnTracker2/db.sqlite3 --out /tmp/vulntracker_export.json
"""
from __future__ import print_function

import argparse
import json
import os
import sqlite3
import sys
from datetime import datetime


LIVE_SCAN_TYPES = (
	"NIST CVEs",
	"CISA exploited",
	"RSS feeds",
	"Shodan",
	"HaveIBeenPwned",
	"Kartoteket iplookup",
	"Kartoteket app",
	"Kartoteket knownexp",
)


def rows(conn, sql, params=()):
	conn.row_factory = sqlite3.Row
	cur = conn.execute(sql, params)
	return [dict(row) for row in cur.fetchall()]


def table_exists(conn, name):
	cur = conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name=?", (name,))
	return cur.fetchone() is not None


def export_comments(conn):
	if not table_exists(conn, "vulnapp_comment") or not table_exists(conn, "django_content_type"):
		return []
	return rows(
		conn,
		"""
		SELECT c.id, c.content, c.created_at, c.updated_at, c.object_id, s.ip_address
		FROM vulnapp_comment c
		JOIN django_content_type t ON t.id = c.content_type_id
		LEFT JOIN vulnapp_shodanscanresult s ON CAST(s.id AS TEXT) = c.object_id
		WHERE t.app_label = 'vulnapp' AND t.model = 'shodanscanresult'
		""",
	)


def main():
	parser = argparse.ArgumentParser(description="Export live vulntracker SQLite data")
	parser.add_argument("--sqlite", required=True, help="Path to vulntracker db.sqlite3")
	parser.add_argument("--out", required=True, help="Output JSON path")
	args = parser.parse_args()

	if not os.path.isfile(args.sqlite):
		sys.stderr.write("SQLite file not found: %s\n" % args.sqlite)
		return 1

	conn = sqlite3.connect(args.sqlite)
	payload = {
		"exported_at": datetime.utcnow().isoformat() + "Z",
		"source": os.path.abspath(args.sqlite),
		"nist_cves": rows(conn, "SELECT * FROM vulnapp_cve") if table_exists(conn, "vulnapp_cve") else [],
		"feeds": rows(conn, "SELECT * FROM vulnapp_feed") if table_exists(conn, "vulnapp_feed") else [],
		"exploited": rows(conn, "SELECT * FROM vulnapp_exploitedvulnerability") if table_exists(conn, "vulnapp_exploitedvulnerability") else [],
		"shodan": rows(conn, "SELECT * FROM vulnapp_shodanscanresult") if table_exists(conn, "vulnapp_shodanscanresult") else [],
		"hibp_breaches": rows(conn, "SELECT * FROM vulnapp_haveibeenpwnedbreaches") if table_exists(conn, "vulnapp_haveibeenpwnedbreaches") else [],
		"hibp_accounts": rows(conn, "SELECT * FROM vulnapp_haveibeenpwnedbreachedaccounts") if table_exists(conn, "vulnapp_haveibeenpwnedbreachedaccounts") else [],
		"scan_status": [],
		"shodan_comments": export_comments(conn),
	}
	if table_exists(conn, "vulnapp_scanstatus"):
		placeholders = ",".join(["?"] * len(LIVE_SCAN_TYPES))
		payload["scan_status"] = rows(
			conn,
			"SELECT * FROM vulnapp_scanstatus WHERE scan_type IN (%s)" % placeholders,
			LIVE_SCAN_TYPES,
		)
	conn.close()

	out_dir = os.path.dirname(os.path.abspath(args.out))
	if out_dir and not os.path.isdir(out_dir):
		os.makedirs(out_dir)

	with open(args.out, "w", encoding="utf-8") as handle:
		json.dump(payload, handle, ensure_ascii=False)

	print("Wrote %s" % args.out)
	for key in ("nist_cves", "feeds", "exploited", "shodan", "hibp_breaches", "hibp_accounts", "scan_status", "shodan_comments"):
		print("%s: %s" % (key, len(payload[key])))
	return 0


if __name__ == "__main__":
	sys.exit(main())
