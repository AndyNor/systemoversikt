# -*- coding: utf-8 -*-
# Change log:
# 2026-12-18: One-off prod sync – set lokal_unik_nokkel on secure UDE matches; create missing/uncertain UDE systems + SystemBruk.
"""
Engangsscript (produksjon): synkroniser UDE sin lokale systemkatalog mot Kartoteket.

1) Sikre matcher: sett System.lokal_unik_nokkel = UDE-id, opprett SystemBruk for UDE hvis mangler.
2) Usikre + klart manglende (+ NovaSchem / Microsoft Intune / WinTid): opprett nytt System
   med forvalter/eier UDE, livslop_status=3, driftsplattform CGI skoleplattform (pk=73),
   lokal_unik_nokkel=UDE-id, og SystemBruk for UDE.

Dry-run er standard. Kjør med --commit for å lagre.

Bruk:
  python manage.py manuell_ude_systemkatalog_synk
  python manage.py manuell_ude_systemkatalog_synk --commit
"""
from datetime import datetime

from django.core.management.base import BaseCommand
from django.db import IntegrityError, transaction

from systemoversikt.models import ApplicationLog, Driftsmodell, System, SystemBruk, Virksomhet

# Produksjon: Utdanningsetaten
UDE_VIRKSOMHET_ID = 162
# Produksjon: CGI skoleplattform
CGI_SKOLEPLATTFORM_ID = 73
DEFAULT_LIVSLOP_STATUS = 3  # Moderne og modent

# (ude_id, felles_system_pk, ude_systemnavn) – oppdater lokal_unik_nokkel, ikke opprett nytt.
SIKRE_MATCHER = (
	(16, 2309, "Driftsportalen"),
	(17, 2386, "Skjema studio"),
	(20, 693, "HR-System"),
	(23, 1005, "Itslearning"),
	(25, 2306, "Jamf School"),
	(34, 1009, "Lærerstyrt internett (LSI)"),
	(38, 915, "NYPOS"),
	(39, 916, "Opera Booking"),
	(40, 541, "PAD"),
	(49, 717, "Service Desk Manager (USD)"),
	(50, 607, "SITS Vision"),
	(52, 2308, "Skolekode"),
	(53, 2314, "Skolemelding"),
	(56, 617, "Sommerskolen Oslo (PASO)"),
	(61, 2317, "Vigilo"),
	(70, 767, "Visma Flyt PPT"),
	(71, 2417, "InSchool"),
	(73, 2311, "WebSak"),
	(76, 1098, "Økonomisystem - Unit4"),
	(84, 1769, "Fiks Folkeregister"),
	(90, 1103, "Infotorg"),
	(100, 547, "PGS-Eksamen"),
	(106, 686, "Artifik"),
)

# (ude_id, systemnavn) – opprett nytt System (usikre + klart manglende + egne UDE-instanser).
# NovaSchem / Microsoft Intune / WinTid: ikke oppdater eksisterende felles-rader.
OPPRETT_NYE = (
	(1, "ACOS Interact"),
	(2, "Adobe Creative Cloud"),
	(3, "Apple School Manager (ASM)"),
	(4, "ArcGIS"),
	(5, "Bruk"),
	(6, "Budsjettsystem"),
	(7, "Cicero"),
	(8, "Rayven"),
	(9, "Classroom Cloud"),
	(10, "Conexus Engage"),
	(11, "Conexus Engage CX Survey"),
	(12, "Confluence (UDE Wiki)"),
	(13, "Datavarehus analyse"),
	(14, "Digital eksamen for privatister"),
	(15, "DKS-portalen (Den Kulturelle Skolesekken)"),
	(18, "Elektronisk stoffkartotek (EcoOnline)"),
	(19, "EQS"),
	(21, "Infoportalen"),
	(22, "iServer 365"),
	(24, "ItsMeID"),
	(26, "Keino"),
	(27, "KGV EU supply"),
	(28, "Koha"),
	(29, "Kursportal Didac"),
	(30, "Kurspåmelding for AAT Kurssenter"),
	(31, "Lightspeed"),
	(32, "Loop meeting"),
	(33, "Lærernes læring"),
	(35, "Microsoft 365"),
	(36, "Microsoft Intune"),
	(37, "NovaSchem"),
	(41, "PixEdit"),
	(42, "Plandisc"),
	(43, "Portalen"),
	(44, "PowerBI"),
	(45, "Produksjon av tjenestekort med navn og foto"),
	(46, "Prøveplattform Oslo - Inspera Assessment"),
	(47, "QlikSense"),
	(48, "Samtykke"),
	(51, "SITS Vision Online"),
	(54, "Skolenettsider"),
	(55, "Sommerskolen (Power Plattform)"),
	(57, "Spesialinntak (Power Plattform)"),
	(58, "Sponsorportalen"),
	(59, "TAO"),
	(60, "TurnItIn"),
	(62, "Vigo bedrift"),
	(63, "Vigo opplæring fag"),
	(64, "Vigo opplæring inntak"),
	(65, "Vigo OT"),
	(66, "Vigo sentral"),
	(67, "Vigo skole"),
	(68, "Vigo Søker"),
	(69, "Vimeo"),
	(72, "WebCruiter"),
	(74, "WebUntis"),
	(75, "WinTid"),
	(77, "Strategilab (Power Plattform)"),
	(78, "Barnehagemyndigheten ROS (Power Plattform)"),
	(79, "Mestring"),
	(80, "Svar inn / Svar ut"),
	(81, "Sjøfartsdirektoratet"),
	(82, "Booking"),
	(83, "CorePublish (Tavla)"),
	(85, "FREG"),
	(86, "GREP"),
	(87, "GSI UDIR"),
	(88, "Have I been pwned (HIBP)"),
	(89, "IDA"),
	(91, "Kontakt- og Reservasjonsregisteret (KRR)"),
	(92, "Lånekassen"),
	(93, "Nasjonalt introduksjonsregister (NIR)"),
	(94, "Nasjonalt skoleregister"),
	(95, "NETS"),
	(96, "ORRAbrann"),
	(97, "Oslo Kommune kontaktsenter (21802180)"),
	(98, "PAS-Eksamen"),
	(99, "PAS-Prøver"),
	(101, "PRK"),
	(102, "Robotic Process Automation (RPA)"),
	(103, "Samordna Opptak"),
	(104, "Vigo kodeverk"),
	(105, "Varslingssystem"),
)


class Command(BaseCommand):
	help = (
		"Synk UDE lokal systemkatalog: sett lokal_unik_nokkel på sikre matcher, "
		"opprett manglende/usikre systemer + SystemBruk for UDE. Dry-run er standard."
	)

	def add_arguments(self, parser):
		parser.add_argument(
			"--commit",
			action="store_true",
			help="Lagre endringer (uten denne flagget kjøres dry-run)",
		)
		parser.add_argument(
			"--log-file",
			default=None,
			help="Sti til loggfil (standard: ude_systemkatalog_synk_<tidsstempel>.log i cwd)",
		)

	def handle(self, *args, **options):
		# 2026-12-18: Dry-run by default – require explicit --commit for production writes.
		commit = options["commit"]
		dry_run = not commit
		log_path = options["log_file"] or self._default_log_path()
		log_lines = []

		def log(line=""):
			self.stdout.write(line)
			log_lines.append(line)

		log(f"=== manuell_ude_systemkatalog_synk {datetime.now().isoformat(timespec='seconds')} ===")
		log(f"Modus: {'DRY RUN (ingen endringer lagres)' if dry_run else 'COMMIT (endringer lagres)'}")
		log(f"Loggfil: {log_path}")
		log(f"UDE virksomhet pk={UDE_VIRKSOMHET_ID}, driftsplattform pk={CGI_SKOLEPLATTFORM_ID}")

		try:
			ude = Virksomhet.objects.get(pk=UDE_VIRKSOMHET_ID)
		except Virksomhet.DoesNotExist:
			log(f"FEIL: Fant ikke Virksomhet pk={UDE_VIRKSOMHET_ID}. Avbryter.")
			self._write_log_file(log_path, log_lines)
			return

		try:
			plattform = Driftsmodell.objects.get(pk=CGI_SKOLEPLATTFORM_ID)
		except Driftsmodell.DoesNotExist:
			log(f"FEIL: Fant ikke Driftsmodell pk={CGI_SKOLEPLATTFORM_ID}. Avbryter.")
			self._write_log_file(log_path, log_lines)
			return

		log(f"Virksomhet: {ude} (pk={ude.pk})")
		log(f"Driftsplattform: {plattform} (pk={plattform.pk})")

		stats = {
			"update_ok": 0,
			"update_skip_same": 0,
			"update_missing": 0,
			"create_ok": 0,
			"create_skip_exists": 0,
			"create_collision": 0,
			"bruk_ok": 0,
			"bruk_skip": 0,
			"errors": 0,
		}

		with transaction.atomic():
			log("\n--- 1) Oppdater sikre matcher (lokal_unik_nokkel + SystemBruk) ---")
			for ude_id, system_pk, ude_navn in SIKRE_MATCHER:
				key = str(ude_id)
				try:
					system = System.objects.get(pk=system_pk)
				except System.DoesNotExist:
					stats["update_missing"] += 1
					stats["errors"] += 1
					log(
						f"FEIL UDE={key} «{ude_navn}»: System pk={system_pk} finnes ikke "
						f"(prod-ID forventet – sjekk at mapping stemmer)."
					)
					continue

				if system.lokal_unik_nokkel == key:
					stats["update_skip_same"] += 1
					log(
						f"SKIP nøkkel pk={system.pk} «{system.systemnavn}»: "
						f"lokal_unik_nokkel er allerede {key}"
					)
				else:
					old = system.lokal_unik_nokkel or "(tom)"
					log(
						f"OPPDATER pk={system.pk} «{system.systemnavn}»: "
						f"lokal_unik_nokkel {old} -> {key} (UDE «{ude_navn}»)"
					)
					if not dry_run:
						system.lokal_unik_nokkel = key
						system.save(update_fields=["lokal_unik_nokkel", "sist_oppdatert"])
					stats["update_ok"] += 1

				self._ensure_systembruk(system, ude, dry_run, log, stats)

			log("\n--- 2) Opprett usikre / manglende systemer ---")
			for ude_id, systemnavn in OPPRETT_NYE:
				key = str(ude_id)
				existing_key = System.objects.filter(lokal_unik_nokkel=key).first()
				if existing_key:
					stats["create_skip_exists"] += 1
					log(
						f"SKIP opprett UDE={key} «{systemnavn}»: "
						f"finnes allerede pk={existing_key.pk} «{existing_key.systemnavn}»"
					)
					self._ensure_systembruk(existing_key, ude, dry_run, log, stats)
					continue

				name_collision = System.objects.filter(
					systemnavn=systemnavn,
					systemforvalter=ude,
				).first()
				if name_collision:
					stats["create_collision"] += 1
					stats["errors"] += 1
					log(
						f"KOLLISJON UDE={key} «{systemnavn}»: samme navn+forvalter finnes allerede "
						f"pk={name_collision.pk} (lokal_unik_nokkel={name_collision.lokal_unik_nokkel!r}). "
						f"Oppretter ikke – håndter manuelt."
					)
					continue

				log(
					f"OPPRETT UDE={key} «{systemnavn}»: "
					f"forvalter/eier={ude.virksomhetsforkortelse}, "
					f"livslop={DEFAULT_LIVSLOP_STATUS}, plattform={plattform.pk}"
				)
				# 2026-12-18: Dry-run must also show planned SystemBruk for new systems.
				if dry_run:
					stats["create_ok"] += 1
					log(f"  SystemBruk OPPRETT UDE for nytt system «{systemnavn}»")
					stats["bruk_ok"] += 1
					continue

				try:
					system = System.objects.create(
						systemnavn=systemnavn,
						systemforvalter=ude,
						systemeier=ude,
						livslop_status=DEFAULT_LIVSLOP_STATUS,
						driftsmodell_foreignkey=plattform,
						lokal_unik_nokkel=key,
					)
				except IntegrityError as exc:
					stats["create_collision"] += 1
					stats["errors"] += 1
					log(f"FEIL UDE={key} «{systemnavn}»: kunne ikke opprette ({exc})")
					continue

				stats["create_ok"] += 1
				log(f"  -> opprettet System pk={system.pk}")
				self._ensure_systembruk(system, ude, dry_run, log, stats)

			if dry_run:
				transaction.set_rollback(True)

		log("\n--- Oppsummering ---")
		log(f"Oppdatert nøkkel:           {stats['update_ok']}")
		log(f"Nøkkel allerede satt:       {stats['update_skip_same']}")
		log(f"Mangler system-pk (prod):   {stats['update_missing']}")
		log(f"Opprettet system:           {stats['create_ok']}")
		log(f"Opprett allerede synket:    {stats['create_skip_exists']}")
		log(f"Navnekollisjon / feil:      {stats['create_collision']}")
		log(f"SystemBruk opprettet:       {stats['bruk_ok']}")
		log(f"SystemBruk fantes:          {stats['bruk_skip']}")
		log(f"Feil totalt:                {stats['errors']}")

		if dry_run:
			log("\n*** DRY RUN – ingen endringer ble lagret. Kjør med --commit for å utføre. ***")
		else:
			ApplicationLog.objects.create(
				event_type="UDE systemkatalog synk",
				message=(
					f"Oppdatert={stats['update_ok']}, opprettet={stats['create_ok']}, "
					f"systembruk={stats['bruk_ok']}, feil={stats['errors']}"
				),
			)

		self._write_log_file(log_path, log_lines)
		log(f"\nLogg skrevet til {log_path}")

	def _ensure_systembruk(self, system, ude, dry_run, log, stats):
		exists = SystemBruk.objects.filter(system=system, brukergruppe=ude).exists()
		if exists:
			stats["bruk_skip"] += 1
			log(f"  SystemBruk UDE finnes for pk={system.pk}")
			return

		log(f"  SystemBruk OPPRETT UDE for pk={system.pk} «{system.systemnavn}»")
		if not dry_run:
			SystemBruk.objects.create(system=system, brukergruppe=ude, ibruk=True)
		stats["bruk_ok"] += 1

	def _default_log_path(self):
		stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
		return f"ude_systemkatalog_synk_{stamp}.log"

	def _write_log_file(self, log_path, log_lines):
		with open(log_path, "w", encoding="utf-8") as log_file:
			log_file.write("\n".join(log_lines))
			log_file.write("\n")
