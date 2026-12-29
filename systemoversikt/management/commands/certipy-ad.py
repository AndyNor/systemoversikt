# -*- coding: utf-8 -*-
from django.core.management.base import BaseCommand
from systemoversikt.views import push_pushover
from systemoversikt.models import *
from django.utils import timezone
from datetime import datetime
import subprocess
import os, time

class Command(BaseCommand):
	def handle(self, **options):
		# 2026-12-29: Run Certipy from the dedicated venv binary so the app venv can drop certipy-ad.

		INTEGRASJON_KODEORD = "ad_certificate_templates"
		LOG_EVENT_TYPE = "ADCS sårbare maler"
		KILDE = "Active Directory OSLOFELLES"
		PROTOKOLL = "LDAP"
		BESKRIVELSE = "Søk etter sårbare sertifikatmaler"
		FILNAVN = ""
		URL = ""
		FREKVENS = "Hver natt"

		try:
			int_config = IntegrasjonKonfigurasjon.objects.get(kodeord=INTEGRASJON_KODEORD)
		except:
			int_config = IntegrasjonKonfigurasjon.objects.create(
					kodeord=INTEGRASJON_KODEORD,
					kilde=KILDE,
					protokoll=PROTOKOLL,
					informasjon=BESKRIVELSE,
					sp_filnavn=FILNAVN,
					url=URL,
					frekvensangivelse=FREKVENS,
					log_event_type=LOG_EVENT_TYPE,
				)

		SCRIPT_NAVN = os.path.basename(__file__)
		int_config.script_navn = SCRIPT_NAVN
		int_config.sp_filnavn = json.dumps(FILNAVN)
		int_config.helsestatus = "Forbereder"
		int_config.save()

		timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
		print(f"\n\n{timestamp} ------ Starter {SCRIPT_NAVN} ------")
		runtime_t0 = time.time()

		try:
			username = os.environ['KARTOTEKET_LDAPUSER'].split("\\")[1]
			password = os.environ['KARTOTEKET_LDAPPASSWORD']
			ldap_server = os.environ["KARTOTEKET_LDAPSERVER"]

			certipy_bin = os.environ.get("KARTOTEKET_CERTIPY_BIN") or "/var/kartoteket/virtualenv/certipy/bin/certipy"
			if not os.path.isfile(certipy_bin) or not os.access(certipy_bin, os.X_OK):
				raise RuntimeError("Certipy binary not found or not executable: %s" % certipy_bin)

			# commands/ -> management/ -> systemoversikt/; JSON files are read from systemoversikt/pki/.
			pki_dir = os.path.join(
				os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))),
				"pki",
			)
			if not os.path.isdir(pki_dir):
				raise RuntimeError("Certipy output directory missing: %s" % pki_dir)

			# Argument list avoids shell interpolation of the LDAP password.
			completed = subprocess.run(
				[
					certipy_bin,
					"find",
					"-json",
					"-stdout",
					"-dc-only",
					"-u", username,
					"-p", password,
					"-target", ldap_server,
					"-enabled",
					"-vulnerable",
					"-timeout", "240",
				],
				cwd=pki_dir,
				shell=False,
				capture_output=True,
				text=True,
			)
			if completed.returncode != 0:
				# Do not include the command line: it contains the LDAP password.
				detail = (completed.stderr or completed.stdout or "").strip()
				raise RuntimeError(
					"Certipy exited with status %s: %s" % (completed.returncode, detail[:500])
				)

			logg_message = f"Kjøring av Certipy utført"
			logg_entry = ApplicationLog.objects.create(event_type=LOG_EVENT_TYPE, message=logg_message)
			print(logg_message)

			# lagre sist oppdatert tidspunkt
			int_config.dato_sist_oppdatert = timezone.now()
			int_config.sist_status = logg_message
			runtime_t1 = time.time()
			logg_total_runtime = int(runtime_t1 - runtime_t0)
			int_config.runtime = logg_total_runtime
			int_config.helsestatus = "Vellykket"
			int_config.save()


		except Exception as e:
			logg_message = f"{SCRIPT_NAVN} feilet med meldingen {e}"
			logg_entry = ApplicationLog.objects.create(event_type=LOG_EVENT_TYPE, message=logg_message)
			print(logg_message)
			import traceback
			int_config.helsestatus = f"Feilet\n{traceback.format_exc()}"
			int_config.save()
			push_pushover(f"{SCRIPT_NAVN} feilet") # Push error
