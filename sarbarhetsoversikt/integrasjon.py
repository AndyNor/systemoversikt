# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Shared IntegrasjonKonfigurasjon updates so vulntracker jobs appear on /admin/integrasjoner/status/.
import time
import traceback

from django.utils import timezone

from systemoversikt.models import IntegrasjonKonfigurasjon


def start_integrasjon(kodeord, kilde, protokoll, informasjon, url, frekvens, log_event_type, script_navn):
	try:
		int_config = IntegrasjonKonfigurasjon.objects.get(kodeord=kodeord)
	except IntegrasjonKonfigurasjon.DoesNotExist:
		int_config = IntegrasjonKonfigurasjon.objects.create(
			kodeord=kodeord,
			kilde=kilde,
			protokoll=protokoll,
			informasjon=informasjon,
			url=url,
			frekvensangivelse=frekvens,
			log_event_type=log_event_type,
		)
	int_config.script_navn = script_navn
	int_config.helsestatus = "Forbereder"
	int_config.save()
	return int_config, time.time()


def finish_integrasjon(int_config, runtime_t0, sist_status, elementer=None):
	int_config.dato_sist_oppdatert = timezone.now()
	int_config.sist_status = sist_status
	int_config.runtime = int(time.time() - runtime_t0)
	if elementer is not None:
		int_config.elementer = elementer
	int_config.helsestatus = "Vellykket"
	int_config.save()


def fail_integrasjon(int_config, error):
	int_config.helsestatus = "Feilet\n%s" % (error if isinstance(error, str) else traceback.format_exc())
	int_config.sist_status = str(error)
	int_config.save()
