#!/bin/sh
# 2026-12-30: Keep oslokommune group-writable so gunicorn/apache can receive root uploads.
git fetch
git reset --hard origin/master
chmod 775 /var/kartoteket/source/systemoversikt/oslokommune