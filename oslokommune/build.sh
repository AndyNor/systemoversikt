#!/bin/sh
# 2026-12-30: Keep oslokommune group-writable so gunicorn/apache can receive root uploads.
# 2026-12-29: Refresh the dedicated Certipy venv and drop leftover certipy-ad from the app venv.
echo "Downloading latest source code.."
git fetch
git reset --hard origin/master

# Gunicorn runs as apache. The git checkout leaves oslokommune as 755 owned by the deploy user.
chmod 775 /var/kartoteket/source/systemoversikt/oslokommune

echo "Installing dependencies.."
pip install -q -r /var/kartoteket/source/systemoversikt/requirements.txt
pip uninstall -y certipy-ad >/dev/null 2>&1 || true

CERTIPY_PIP=/var/kartoteket/virtualenv/certipy/bin/pip
if [ -x "$CERTIPY_PIP" ]; then
	echo "Installing Certipy dependencies.."
	"$CERTIPY_PIP" install -q -r /var/kartoteket/source/systemoversikt/requirements-certipy.txt
else
	echo "Certipy venv missing: /var/kartoteket/virtualenv/certipy"
	exit 1
fi


echo "Migrating database.."
#python /var/kartoteket/source/systemoversikt/manage.py makemigrations
python /var/kartoteket/source/systemoversikt/manage.py migrate

echo "Collecting static files.."
python /var/kartoteket/source/systemoversikt/manage.py collectstatic --noinput

echo "Restarting gunicorn.."
sudo systemctl restart gunicorn-mysite.service

echo "Restarting webserver.."
sudo systemctl restart httpd.service

echo "Server is now updated!"
