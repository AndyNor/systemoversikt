"""systemoversikt URL Configuration
The `urlpatterns` list routes URLs to views. For more information please see:
	https://docs.djangoproject.com/en/1.11/topics/http/urls/
"""
# 2026-12-30: Root-only file upload to oslokommune/.
# 2026-12-30: NIST CVE, CISA, news, Shodan and HaveIBeenPwned pages under /sikkerhet/.
# 2026-12-28: /sikkerhet/ad/ukjente_identer/grupper/ – on-demand AD group names for the slow ident report.
# 2026-12-28: vulnstats_whereis capture allows / again – Qualys titles such as Erlang/OTP contain slashes.
# 2026-12-22: Anchor loose routes, unique URL names, tighter captures – stops prefix swallow and reverse slash mismatch.
# 2026-12-22: /virksomhet/arkivprotokoll/<pk>/ registered before virksomhet/<pk>/.
# 2026-12-18: /virksomhet/systemer/<pk>/import/ – UDE Excel system catalogue import.
# 2026-12-18: /virksomhet/systemer/<pk>/ – combined bruk/forvalter/drifter overview.
# 2026-11-25: /sikkerhet/risiko/mine-tiltak/ – tiltak assigned to logged-in user.
# 2026-11-16: epost on /api/kiprotokoll/search/ again = personal systemforvalter only (not virksomhet-wide).
# 2026-11-11: Removed GET /api/kiprotokoll/ and /api/klientside/kiprotokoll/ – only POST search remains.
# 2026-11-11: POST /api/kiprotokoll/search/ – body epost or virksomhet; returns [{id, navn}, ...].
# 2026-11-10: Stub JSON API at /api/kiprotokoll/ (APIKeys navn ki_protokoll_innsamling); empty data for now.
# 2026-11-04: Godkjente digitale arkiv moved to /systemer/; new Arkiv-rapport overview.
# 2026-11-01: POST dismiss for forvalter Azure key expiry banner (session until X).
# 2026-11-01: System detaljer – inline edit routes for Systemeier/Systemforvalter (virksomhet + persons).
# 2026-12-22: SystemBruk merge route – merge into an inactive bruk on the target system.
# 2026-12-17: SystemBruk move-to-another-system routes on /systemer/bruk/<pk>/.
# 2026-10-15: SystemBruk inline edit save/search routes on /systemer/bruk/<pk>/.
# 2026-10-12: Tool listing systems with old electronic-archive fields (migration checklist).
# 2026-10-12: Inline save for GodkjentElektroniskArkiv on systemdetaljer.
# 2026-10-01: Removed sammenstilling assessment save/apply routes – hovedkategori level is computed automatically.
# 2026-10-01: Mal editor – POST api/nodes/<nid>/delete/ for removing duplicate subcategories.
# 2026-10-01: On-demand AD phone lookup for user profile at /brukere/ad/<pk>/telefon/.
# 2026-09-29: Tool looking up active AD users by e-mail list at /tools/users_by_email.
# 2026-09-29: Tool listing DRIFT AD users not in a supplied list at /tools/drift_users_not_in_list.
# 2026-09-25: Sårbarhetssaker inline save – POST ny/lagre and <pk>/lagre for list autosave.
# 2026-09-25: Sårbarhetssaker – list, detail, create and edit under /sikkerhet/sarbarhetssaker/.
# 2026-09-15: Dokumentasjonsforvaltning information page at /systemer/dokumentasjonsforvaltning/.
# 2026-09-15: OKA overview page at /systemer/informasjonskategorier/.
# 2026-09-15: Last inn OKA – systemadministrator Excel upload.
# 2026-09-15: Informasjonskategori (OKA) search/save APIs on system and systembruk.
# 2026-09-15: Arkivoverføring mottakersystem search API.
# 2026-09-15: Arkivoverføring bulk/edit/delete under systemer/.
# 2026-08-23: OIDC failure restores deep-link via oidc_login_failure (was /?login=failed).
# 2026-12-22: Risk re-login popup landing page – GET /sikkerhet/risiko/reauth/.
# 2026-08-23: Risk AJAX session ping – GET /sikkerhet/risiko/api/session/.
# 2026-07-02: BloodHound – single /sikkerhet/bloodhound/ page; legacy status/findings URLs redirect.
# 2026-07-02: sikkerhet/sarbarheter/ – landing page for Qualys, Defender and compare reports.
# 2026-08-13: Global tiltak/unntak list routes; unntak CRUD under collection actions.
# 2026-07-01: Removed legacy /sikkerhet/risiko/<pk>/ routes – collection/ prefix only.
# 2026-07-01: Virksomhet viewpoints, collection URL prefix, read-access API gates.
# 2026-06-30: risikosamling delete URL – owner-only POST from list page.
# 2026-06-24: Risk scenario/tiltak AJAX API routes.
# 2026-06-30: Membership and virksomhet API routes for risikosamling access control.
# 2026-06-24: Security risk module URLs under /sikkerhet/risiko/.
# 2026-07-06: Sammenstilling URLs – group-owned instances on shared templates.
# 2026-07-07: Sammenstilling reader_groups admin APIs – superuser assign lesergrupper from list.
# 2026-07-07: Sammenstilling owner-group admin APIs – superuser reassign eiergruppe from list.
# 2026-07-07: Mal JSON export/import URLs – superuser transfer between environments.
# 2026-07-08: Risk snapshot list/detail URLs – read-only archived JSON views.
# 2026-06-24: CA rules detail URL – /rules/<pk>/ for single Azure policy; list stays at /rules/.
# 2026-06-23: BloodHound upload API and status page.
# 2026-06-23: Developer docs URL for Tjeneste- og systemoversikt API.
# 2026-06-21: Removed commented dead URL routes (smartkartlegging, prk API, passwdexpire, etc.).
# 2026-06-22: Removed commented DRF restapi router – retired, APIs live in views.py.
# 2026-06-21: Removed Definisjon URL routes and organisasjon import – feature retired.
# 2026-06-21: Removed commented UBW URL routes – module retired.
# 2026-06-21: Removed behandlinger and DPIA URL routes – functionality moved to Behandlingsoversikten.
from django.contrib import admin
from django.conf.urls import include
from django.conf import settings
from django.urls import include, path, re_path
from django.views.generic.base import RedirectView

import systemoversikt.views as views
import systemoversikt.views_import as views_import
import systemoversikt.views_informasjonskategori as views_informasjonskategori
import systemoversikt.api_bloodhound as api_bloodhound
import systemoversikt.views_bloodhound as views_bloodhound
import systemoversikt.views_risiko as views_risiko
import systemoversikt.views_risiko_rammeverk as views_risiko_rammeverk
import systemoversikt.views_risk_snapshot as views_risk_snapshot
import systemoversikt.views_sarbarhetssak as views_sarbarhetssak
import sarbarhetsoversikt.views as views_sarbarhetsoversikt
import systemoversikt.api_risiko as api_risiko
import systemoversikt.api_risiko_rammeverk as api_risiko_rammeverk
import systemoversikt.api_risiko_sammenstilling as api_risiko_sammenstilling
import systemoversikt.api_risiko_virksomhet as api_risiko_virksomhet

favicon_view = RedirectView.as_view(url='/static/favicon/favicon.ico', permanent=True)

urlpatterns = [
	re_path(r'^favicon\.ico$', favicon_view),
	re_path(r'^debug_info$', views.debug_info, name='debug_info'),
	re_path(r'^$', views.home, name='home'),
	re_path(r'^chart/$', views.home_chart, name='home_chart'),
	re_path(r'^oidc/', include('mozilla_django_oidc.urls')),
	re_path(r'^oidc-login-failed/$', views.oidc_login_failure_view, name='oidc_login_failure'),
	re_path(r'^login/$', admin.site.login, name='login'),
	re_path(r'^logout/$', admin.site.logout, name='logout'),
	re_path(r'^dismiss-forvalter-secret-alert/$', views.dismiss_forvalter_secret_alert, name='dismiss_forvalter_secret_alert'),
	re_path(r'^sok/$', views.search, name='search'),
	re_path(r'^ikke_byttet_passord/$', views.ikke_byttet_passord_annet, name="ikke_byttet_passord_annet"),
	re_path(r'^ikke_byttet_passord_normal_users/$', views.ikke_byttet_passord_normal_users, name="ikke_byttet_passord_normal_users"),
	re_path(r'^monitoring/top-slow-pages/$', views.top_slow_pages, name='top_slow_pages'),
	re_path(r'^monitoring/errors/$', views.recent_errors, name='recent_errors'),



	re_path(r'^admin/profil/$', views.minside, name="minside"),
	re_path(r'^admin/logger/database/$', views.logger, name='logger'),
	re_path(r'^admin/logger/audit/$', views.logger_audit, name='logger_audit'),
	re_path(r'^admin/logger/autentisering/$', views.logger_autentisering, name='logger_autentisering'),
	re_path(r'^admin/logger/api/$', views.logger_api, name='logger_api'),
	re_path(r'^admin/logger/risiko/$', views.logger_risiko, name='logger_risiko'),
	re_path(r'^admin/roller/$', views.roller, name='roller'),
	re_path(r'^admin/rettigheter/$', views.permissions, name='permissions'),
	re_path(r'^admin/erstattansvarlig/$', views.ansvarlig_bytte, name='ansvarlig_bytte'),
	re_path(r'^admin/valgbarekategorier/$', views.valgbarekategorier, name='valgbarekategorier'),
	re_path(r'^admin/oka/last-inn/$', views_informasjonskategori.oka_last_inn, name='oka_last_inn'),
	re_path(r'^admin/oslokommune/last-opp/$', views.oslokommune_last_opp, name='oslokommune_last_opp'),
	re_path(r'^admin/bytt_virksomhet/$', views.bytt_virksomhet, name='bytt_virksomhet'),
	re_path(r'^admin/databasestatistikk/$', views.databasestatistikk, name='databasestatistikk'),
	re_path(r'^admin/system_til_programvare/$', views.system_til_programvare, name='system_til_programvare_indeks'),
	re_path(r'^admin/system_til_programvare/(?P<system_id>\d{1,8})/$', views.system_til_programvare, name='system_til_programvare'),
	re_path(r'^admin/nyheter/$', views.alle_nyheter, name='alle_nyheter'),
	re_path(r'^admin/bruksstatistikk/$', views.admin_visitors, name='admin_visitors'),
	re_path(r'^admin/integrasjoner/status/$', views.rapport_cmdb_status, name='rapport_cmdb_status'),
	re_path(r'^admin/api_oversikt/$', views.api_overview, name="api_overview"),
	re_path(r'^admin/api_oversikt/tjeneste_og_systemoversikt/$', views.api_tjeneste_systemoversikt_docs, name='api_tjeneste_systemoversikt_docs'),
	re_path(r'^admin/api_oversikt/sarbarhetsoversikten/$', views.api_vulnapp_docs, name='api_vulnapp_docs'),
	# må stå til sist etter alle andre /admin/
	re_path(r'^admin/', admin.site.urls, name="admin"),


	re_path(r'^brukere/$', views.brukere_startside, name="brukere_startside"),
	re_path(r'^brukere/organisasjon/enhet/$', views.virksomhet_enhetsok, name='virksomhet_enhetsok'),
	re_path(r'^brukere/organisasjon/enhet/(?P<pk>\d{1,8})/$', views.enhet_detaljer, name='enhet_detaljer'),
	re_path(r'^brukere/ad_flereidenter/$', views.cmdb_ad_flere_brukeridenter, name='cmdb_ad_flere_brukeridenter'),
	re_path(r'^brukere/ad_logger/$', views.logger_users, name='logger_users'),
	re_path(r'^brukere/entraidbruker/$', views.entra_id_oppslag, name='entra_id_oppslag'),
	re_path(r'^brukere/ad/(?P<pk>\d{1,8})/$', views.bruker_detaljer, name='bruker_detaljer'),
	re_path(r'^brukere/ad/(?P<pk>\d{1,8})/telefon/$', views.bruker_telefon, name='bruker_telefon'),
	re_path(r'^brukere/ad/$', views.bruker_sok, name='bruker_sok'),
	re_path(r'^brukere/ad_brukerlistesok/$', views.ad_brukerlistesok, name='cmdb_ad_brukerlistesok'),
	re_path(r'^brukere/adgruppe/$', views.alle_adgrupper, name='alle_adgrupper'),
	re_path(r'^brukere/adgruppe/(?P<pk>\d{1,8})/$', views.adgruppe_detaljer_optimized, name='adgruppe_detaljer'),
	re_path(r'^brukere/adgruppe_graf/(?P<pk>\d{1,8})/$', views.adgruppe_graf, name='adgruppe_graf'),
	re_path(r'^brukere/prk_userlookup/$', views.prk_userlookup, name='prk_userlookup'),
	re_path(r'^brukere/ad_lookup/$', views.ad, name='ad'),
	re_path(r'^brukere/ad_analyse/$', views.ad_analyse, name='ad_analyse'),
	re_path(r'^brukere/ad_orgunit/$', views.adorgunit_detaljer, name='adorgunit_detaljer'),
	re_path(r'^brukere/ad_orgunit/(?P<pk>\d{1,8})/$', views.adorgunit_detaljer, name='adorgunit_detaljer_pk'),
	re_path(r'^brukere/ad_lookup/(?P<name>[-._a-zA-Z0-9\s]{2,100})/$', views.ad_details, name='ad_details'),  #denne må komme etter ad/adgrupper/
	# i AD er følgende tegn ulovlige: # + " \ < > ; (RFC 2253)
	# komma tillates da det brukes for å skille elementer fra hverandre
	# leading space eller #, samt trailing space er heller ikke tillatt, men vi gjør ikke noe med dem.
	re_path(r'^brukere/ad_lookup_recursive/(?P<group>[^/#\+\"\\\<\>\;]{2,200})/$', views.recursive_group_members, name='recursive_group_members'),
	re_path(r'^brukere/ad_lookup_exact/(?P<name>[^/#\+\"\\\<\>\;]{2,200})/$', views.ad_exact, name='ad_exact'),
	re_path(r'^brukere/ad_gruppeanalyse/$', views.ad_gruppeanalyse, name='ad_gruppeanalyse'),
	re_path(r'^brukere/o365_lisenser/$', views.o365_lisenser, name='o365_lisenser'),
	re_path(r'^brukere/entra_id/auth/$', views.rapport_entra_id_auth, name='rapport_entra_id_auth'),
	re_path(r'^brukere/identer/$', views.rapport_ad_identer, name='rapport_ad_identer'),
	re_path(r'^brukere/azure/uten_epost/$', views.cmdb_uten_epost_stat, name='cmdb_uten_epost_stat'),


	re_path(r'^sikkerhet/sarbarheter/$', views.sikkerhet_sarbarheter, name="sikkerhet_sarbarheter"),
	# 2026-12-30: NIST CVE, CISA, news, Shodan and HaveIBeenPwned moved from vulntracker.
	path('sikkerhet/cve/', views_sarbarhetsoversikt.cve, name='sarbarhet_cve'),
	path('sikkerhet/cve/uten-treff/', views_sarbarhetsoversikt.cve_without, name='sarbarhet_cve_uten_treff'),
	path('sikkerhet/cisa/', views_sarbarhetsoversikt.cisa_known, name='sarbarhet_cisa'),
	path('sikkerhet/nyheter/', views_sarbarhetsoversikt.news, name='sarbarhet_nyheter'),
	path('sikkerhet/shodan/', views_sarbarhetsoversikt.shodan, name='sarbarhet_shodan'),
	path('sikkerhet/shodan/stale/', views_sarbarhetsoversikt.shodan_stale, name='sarbarhet_shodan_stale'),
	path('sikkerhet/shodan/kommentar/', views_sarbarhetsoversikt.add_comment, name='sarbarhet_shodan_kommentar'),
	path('sikkerhet/haveibeenpwned/', views_sarbarhetsoversikt.haveibeenpwned_breaches, name='sarbarhet_hibp'),
	path('sikkerhet/haveibeenpwned/bruker/<str:email>/', views_sarbarhetsoversikt.get_breaches_for_user, name='sarbarhet_hibp_user'),
	path('sikkerhet/haveibeenpwned/<str:breach_name>/', views_sarbarhetsoversikt.breached_users_list, name='sarbarhet_hibp_breach'),
	re_path(r'^sikkerhet/sarbarheter/sok/$', views.sikkerhet_sarbarheter_sok, name="sikkerhet_sarbarheter_sok"),  # 2026-09-29: CVE/title/description search from landing page.
	re_path(r'^sikkerhet/sarbarhetssaker/$', views_sarbarhetssak.sarbarhetssak_liste, name='sarbarhetssak_liste'),
	re_path(r'^sikkerhet/sarbarhetssaker/ny/lagre/$', views_sarbarhetssak.sarbarhetssak_opprett_lagre, name='sarbarhetssak_opprett_lagre'),
	re_path(r'^sikkerhet/sarbarhetssaker/ny/$', views_sarbarhetssak.sarbarhetssak_opprett, name='sarbarhetssak_opprett'),
	re_path(r'^sikkerhet/sarbarhetssaker/(?P<pk>\d+)/lagre/$', views_sarbarhetssak.sarbarhetssak_endre_lagre, name='sarbarhetssak_lagre'),
	re_path(r'^sikkerhet/sarbarhetssaker/(?P<pk>\d+)/endre/$', views_sarbarhetssak.sarbarhetssak_endre, name='sarbarhetssak_endre'),
	re_path(r'^sikkerhet/sarbarhetssaker/(?P<pk>\d+)/$', views_sarbarhetssak.sarbarhetssak_detaljer, name='sarbarhetssak_detaljer'),
	re_path(r'^sikkerhet/vulnstats/overview/$', views.vulnstats, name="vulnstats"),
	re_path(r'^sikkerhet/azure_vulnstats/overview/$', views.azure_vulnstats, name="azure_vulnstats"),
	re_path(r'^sikkerhet/azure_vulnstats/vendors/$', views.azure_vulnstats_vendors, name="azure_vulnstats_vendors"),  # 2026-09-29: Vendor table moved off overview (performance).
	re_path(r'^sikkerhet/azure_vulnstats/qualys_compare/$', views.azure_vulnstats_qualys_compare, name="azure_vulnstats_qualys_compare"),
	re_path(r'^sikkerhet/azure_vulnstats/product/(?P<vendor>[^/]+)/(?P<product>[^/]+)/$', views.azure_vulnstats_product, name="azure_vulnstats_product"),
	re_path(r'^sikkerhet/azure_vulnstats/os/(?P<os>[^/]+)/$', views.azure_vulnstats_os, name="azure_vulnstats_os"),
	re_path(r'^sikkerhet/vulnstats/severity/(?P<severity>\d{1})/$', views.vulnstats_severity, name="vulnstats_severity"),
	re_path(r'^sikkerhet/vulnstats/severity/exploited/(?P<severity>\d{1})/$', views.vulnstats_severity_known_exploited, name="vulnstats_severity_known_exploited"),
	re_path(r'^sikkerhet/vulnstats/severity/exploited/public_facing/(?P<severity>\d{1})/$', views.vulnstats_severity_known_exploited_public, name="vulnstats_severity_known_exploited_public"),
	# 2026-12-28: Allow / in vuln – title is the rest of the path (e.g. Erlang/OTP ...).
	re_path(r'^sikkerhet/vulnstats/whereis/(?P<vuln>.+)?/$', views.vulnstats_whereis, name="vulnstats_whereis"),
	re_path(r'^sikkerhet/vulnstats/ukjente_servere/$', views.vulnstats_ukjente_servere, name="vulnstats_ukjente_servere"),
	re_path(r'^sikkerhet/vulnstats/eol/(?P<severity>\d{1})/$', views.vulnstats_severity_eol, name="vulnstats_severity_eol"),
	re_path(r'^sikkerhet/vulnstats/severity/not_current/(?P<severity>\d{1})/$', views.vulnstats_severity_not_current, name="vulnstats_severity_not_current"),
	re_path(r'^sikkerhet/vulnstats/severity/exploited/not_current/(?P<severity>\d{1})/$', views.vulnstats_severity_known_exploited_not_current, name="vulnstats_severity_known_exploited_not_current"),
	re_path(r'^sikkerhet/vulnstats/severity/exploited/public_facing/not_current/(?P<severity>\d{1})/$', views.vulnstats_severity_known_exploited_public_not_current, name="vulnstats_severity_known_exploited_public_not_current"),
	re_path(r'^sikkerhet/vulnstats/all_offerings/$', views.vulnstats_offerings, name="vulnstats_offerings"),
	re_path(r'^sikkerhet/vulnstats/search/$', views.vulnstats_search, name="vulnstats_search"),
	re_path(r'^sikkerhet/vulnstats/offering/$', views.vulnstats_offering, name="vulnstats_offering_liste"),
	re_path(r'^sikkerhet/vulnstats/offering/(?P<pk>\d{1,8})/$', views.vulnstats_offering, name="vulnstats_offering"),
	re_path(r'^sikkerhet/vulnstats/all/$', views.vulnstats_all, name="vulnstats_all"),
	re_path(r'^sikkerhet/vulnstats/datakvalitet/$', views.vulnstats_datakvalitet, name="vulnstats_datakvalitet"),
	re_path(r'^sikkerhet/vulnstats/netteverk/$', views.vulnstats_nettverk, name="vulnstats_nettverk"),
	re_path(r'^sikkerhet/vulnstats/servere_uten_vuln/$', views.vulnstats_servere_uten_vuln, name="vulnstats_servere_uten_vuln"),
	re_path(r'^sikkerhet/sikkerhetsavvik/$', views.o365_avvik, name='o365_avvik'),
	re_path(r'^sikkerhet/sikkerhetstester/$', views.rapport_sikkerhetstester, name="rapport_sikkerhetstester"),
	re_path(r'^sikkerhet/risiko/$', views_risiko.risiko_scope_list, name='risiko_scope_list'),
	re_path(r'^sikkerhet/risiko/api/session/$', views_risiko.api_risiko_session_ping, name='api_risiko_session_ping'),
	re_path(r'^sikkerhet/risiko/reauth/$', views_risiko.risiko_reauth_done, name='risiko_reauth_done'),
	# 2026-11-25: Cross-collection uønskede hendelser sorted by inherent risk level.
	re_path(r'^sikkerhet/risiko/hendelser/$', views_risiko.risiko_hendelser_oversikt, name='risiko_hendelser_oversikt'),
	re_path(r'^sikkerhet/risiko/tiltak/$', views_risiko.risiko_tiltak_oversikt, name='risiko_tiltak_oversikt'),
	# 2026-11-25: Mine tiltak – tiltak assigned to the logged-in user.
	re_path(r'^sikkerhet/risiko/mine-tiltak/$', views_risiko.risiko_mine_tiltak, name='risiko_mine_tiltak'),
	re_path(r'^sikkerhet/risiko/unntak/$', views_risiko.risiko_unntak_oversikt, name='risiko_unntak_oversikt'),
	re_path(r'^sikkerhet/risiko/ny/$', views_risiko.risiko_scope_create, name='risiko_scope_create'),
	re_path(r'^sikkerhet/risiko/import/$', views_risiko.risiko_import, name='risiko_import'),
	re_path(r'^sikkerhet/risiko/akseptkriterier/eksporter/$', views_risiko.risiko_akseptkriterier_eksporter, name='risiko_akseptkriterier_eksporter'),
	re_path(r'^sikkerhet/risiko/akseptkriterier/importer/$', views_risiko.risiko_akseptkriterier_importer, name='risiko_akseptkriterier_importer'),
	re_path(r'^sikkerhet/risiko/akseptkriterier/rediger/$', views_risiko.risiko_akseptkriterier_rediger, name='risiko_akseptkriterier_rediger'),
	re_path(r'^sikkerhet/risiko/akseptkriterier/$', views_risiko.risiko_akseptkriterier, name='risiko_akseptkriterier'),
	re_path(r'^sikkerhet/risiko/rammeverk/$', views_risiko_rammeverk.risiko_rammeverk_list, name='risiko_rammeverk_list'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/ny-fra-fil/$', views_risiko_rammeverk.risiko_mal_opprett_fra_fil, name='risiko_mal_opprett_fra_fil'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/(?P<slug>[-a-z0-9]+)/eksporter/$', views_risiko_rammeverk.risiko_mal_eksporter, name='risiko_mal_eksporter'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/(?P<slug>[-a-z0-9]+)/importer/$', views_risiko_rammeverk.risiko_mal_importer, name='risiko_mal_importer'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/(?P<slug>[-a-z0-9]+)/rediger/$', views_risiko_rammeverk.risiko_mal_rediger, name='risiko_mal_rediger'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/(?P<slug>[-a-z0-9]+)/api/taxonomy/$', api_risiko_rammeverk.api_risiko_mal_taxonomy, name='api_risiko_mal_taxonomy'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/(?P<slug>[-a-z0-9]+)/api/nodes/active/$', api_risiko_rammeverk.api_risiko_mal_active_nodes, name='api_risiko_mal_active_nodes'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/(?P<slug>[-a-z0-9]+)/api/nodes/create/$', api_risiko_rammeverk.api_risiko_mal_node_create, name='api_risiko_mal_node_create'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/(?P<slug>[-a-z0-9]+)/api/nodes/(?P<nid>\d{1,8})/update/$', api_risiko_rammeverk.api_risiko_mal_node_update, name='api_risiko_mal_node_update'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/(?P<slug>[-a-z0-9]+)/api/nodes/(?P<nid>\d{1,8})/move/$', api_risiko_rammeverk.api_risiko_mal_node_move, name='api_risiko_mal_node_move'),
	re_path(r'^sikkerhet/risiko/rammeverk/mal/(?P<slug>[-a-z0-9]+)/api/nodes/(?P<nid>\d{1,8})/delete/$', api_risiko_rammeverk.api_risiko_mal_node_delete, name='api_risiko_mal_node_delete'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/ny/$', views_risiko_rammeverk.risiko_sammenstilling_create, name='risiko_sammenstilling_create'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/api/create/$', api_risiko_sammenstilling.api_risiko_sammenstilling_create, name='api_risiko_sammenstilling_create'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/api/create-options/$', api_risiko_sammenstilling.api_risiko_sammenstilling_create_options, name='api_risiko_sammenstilling_create_options'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/api/owner-group-options/$', api_risiko_sammenstilling.api_risiko_sammenstilling_owner_group_options, name='api_risiko_sammenstilling_owner_group_options'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/owner-group/$', api_risiko_sammenstilling.api_risiko_sammenstilling_owner_group_update, name='api_risiko_sammenstilling_owner_group_update'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/reader-groups/$', api_risiko_sammenstilling.api_risiko_sammenstilling_reader_groups, name='api_risiko_sammenstilling_reader_groups'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/reader-groups/update/$', api_risiko_sammenstilling.api_risiko_sammenstilling_reader_groups_update, name='api_risiko_sammenstilling_reader_groups_update'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/snapshot/$', views_risk_snapshot.risiko_sammenstilling_snapshot_list, name='risiko_sammenstilling_snapshot_list'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/aktivitet/$', views_risiko_rammeverk.risiko_sammenstilling_activity, name='risiko_sammenstilling_activity'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/snapshot/(?P<snapshot_id>[0-9a-f-]{36})/$', views_risk_snapshot.risiko_sammenstilling_snapshot_detail, name='risiko_sammenstilling_snapshot_detail'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/$', views_risiko_rammeverk.risiko_sammenstilling_detail, name='risiko_sammenstilling_detail'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/archive/$', views_risiko_rammeverk.risiko_sammenstilling_archive, name='risiko_sammenstilling_archive'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/kartlegging/$', views_risiko_rammeverk.risiko_sammenstilling_kartlegging, name='risiko_sammenstilling_kartlegging'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/taxonomy/$', api_risiko_sammenstilling.api_risiko_sammenstilling_taxonomy, name='api_risiko_sammenstilling_taxonomy'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/nodes/active/$', api_risiko_sammenstilling.api_risiko_sammenstilling_active_nodes, name='api_risiko_sammenstilling_active_nodes'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/scenarios/$', api_risiko_sammenstilling.api_risiko_sammenstilling_scenarios, name='api_risiko_sammenstilling_scenarios'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/links/create/$', api_risiko_sammenstilling.api_risiko_sammenstilling_link_create, name='api_risiko_sammenstilling_link_create'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/links/(?P<lid>\d{1,8})/delete/$', api_risiko_sammenstilling.api_risiko_sammenstilling_link_delete, name='api_risiko_sammenstilling_link_delete'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/rollup/$', api_risiko_sammenstilling.api_risiko_sammenstilling_rollup, name='api_risiko_sammenstilling_rollup'),
	re_path(r'^sikkerhet/risiko/rammeverk/sammenstilling/(?P<pk>\d{1,8})/api/nodes/(?P<nid>\d{1,8})/scenarios/$', api_risiko_sammenstilling.api_risiko_sammenstilling_node_scenarios, name='api_risiko_sammenstilling_node_scenarios'),
	re_path(r'^sikkerhet/risiko/api/systemer/sok/$', api_risiko.api_risiko_systemer_sok, name='api_risiko_systemer_sok'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/tilgangsgrupper/api/groups/$', api_risiko_virksomhet.api_risiko_read_groups_list, name='api_risiko_read_groups_list'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/tilgangsgrupper/api/groups/create/$', api_risiko_virksomhet.api_risiko_read_group_create, name='api_risiko_read_group_create'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/tilgangsgrupper/api/groups/(?P<gid>\d{1,8})/members/(?P<user_id>\d{1,8})/remove/$', api_risiko_virksomhet.api_risiko_read_group_member_remove, name='api_risiko_read_group_member_remove'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/tilgangsgrupper/api/groups/(?P<gid>\d{1,8})/members/add/$', api_risiko_virksomhet.api_risiko_read_group_member_add, name='api_risiko_read_group_member_add'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/tilgangsgrupper/api/groups/(?P<gid>\d{1,8})/members/$', api_risiko_virksomhet.api_risiko_read_group_members, name='api_risiko_read_group_members'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/tilgangsgrupper/api/groups/(?P<gid>\d{1,8})/$', api_risiko_virksomhet.api_risiko_read_group_update, name='api_risiko_read_group_update'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/tilgangsgrupper/api/groups/(?P<gid>\d{1,8})/delete/$', api_risiko_virksomhet.api_risiko_read_group_delete, name='api_risiko_read_group_delete'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/tilgangsgrupper/api/groups/(?P<gid>\d{1,8})/brukere/sok/$', api_risiko_virksomhet.api_risiko_read_group_brukere_sok, name='api_risiko_read_group_brukere_sok'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/tilgangsgrupper/$', views_risiko.risiko_virksomhet_tilgangsgrupper, name='risiko_virksomhet_tilgangsgrupper'),
	re_path(r'^sikkerhet/risiko/virksomhet/(?P<vid>\d{1,8})/$', views_risiko.risiko_virksomhet_list, name='risiko_virksomhet_list'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/meta/$', api_risiko.api_risiko_meta, name='api_risiko_meta'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scenarios/$', api_risiko.api_risiko_scenarios_list, name='api_risiko_scenarios_list'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scenarios/create/$', api_risiko.api_risiko_scenario_create, name='api_risiko_scenario_create'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scenarios/(?P<sid>\d{1,8})/$', api_risiko.api_risiko_scenario_detail, name='api_risiko_scenario_detail'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scenarios/(?P<sid>\d{1,8})/update/$', api_risiko.api_risiko_scenario_update, name='api_risiko_scenario_update'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scenarios/(?P<sid>\d{1,8})/delete/$', api_risiko.api_risiko_scenario_delete, name='api_risiko_scenario_delete'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scenarios/(?P<sid>\d{1,8})/actions/create/$', api_risiko.api_risiko_action_create, name='api_risiko_action_create'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scenarios/(?P<sid>\d{1,8})/actions/(?P<aid>\d{1,8})/update/$', api_risiko.api_risiko_action_update, name='api_risiko_action_update'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scenarios/(?P<sid>\d{1,8})/actions/(?P<aid>\d{1,8})/delete/$', api_risiko.api_risiko_action_delete, name='api_risiko_action_delete'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/actions/create/$', api_risiko.api_risiko_scope_action_create, name='api_risiko_scope_action_create'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/actions/(?P<aid>\d{1,8})/update/$', api_risiko.api_risiko_scope_action_update, name='api_risiko_scope_action_update'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/actions/(?P<aid>\d{1,8})/delete/$', api_risiko.api_risiko_scope_action_delete, name='api_risiko_scope_action_delete'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/actions/(?P<aid>\d{1,8})/unntak/$', api_risiko.api_risiko_action_unntak_list_create, name='api_risiko_action_unntak_list_create'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/actions/(?P<aid>\d{1,8})/unntak/(?P<uid>\d{1,8})/$', api_risiko.api_risiko_action_unntak_detail, name='api_risiko_action_unntak_detail'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scope/virksomhet/$', api_risiko.api_risiko_scope_virksomhet, name='api_risiko_scope_virksomhet'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/members/add/$', api_risiko.api_risiko_member_add, name='api_risiko_member_add'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/members/(?P<user_id>\d{1,8})/remove/$', api_risiko.api_risiko_member_remove, name='api_risiko_member_remove'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/members/$', api_risiko.api_risiko_members_list, name='api_risiko_members_list'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/participant-groups/add/$', api_risiko.api_risiko_participant_group_add, name='api_risiko_participant_group_add'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/participant-groups/(?P<gid>\d{1,8})/remove/$', api_risiko.api_risiko_participant_group_remove, name='api_risiko_participant_group_remove'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/participant-groups/sok/$', api_risiko.api_risiko_participant_groups_sok, name='api_risiko_participant_groups_sok'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/brukere/sok/$', api_risiko.api_risiko_brukere_sok, name='api_risiko_brukere_sok'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/tiltak/ansvarlig/sok/$', api_risiko.api_risiko_tiltak_ansvarlig_sok, name='api_risiko_tiltak_ansvarlig_sok'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/virksomheter/sok/$', api_risiko.api_risiko_virksomheter_sok, name='api_risiko_virksomheter_sok'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/scope/$', api_risiko.api_risiko_scope_update, name='api_risiko_scope_update'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/omfang-figur/$', api_risiko.api_risiko_omfang_figur, name='api_risiko_omfang_figur'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/api/omfang-figur-original/$', api_risiko.api_risiko_omfang_figur_original, name='api_risiko_omfang_figur_original'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/fil/omfang/$', views_risiko.risiko_scope_fil_omfang, name='risiko_scope_fil_omfang'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/fil/omfang-original/$', views_risiko.risiko_scope_fil_omfang_original, name='risiko_scope_fil_omfang_original'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/snapshot/$', views_risk_snapshot.risiko_scope_snapshot_list, name='risiko_scope_snapshot_list'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/aktivitet/$', views_risiko.risiko_scope_activity, name='risiko_scope_activity'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/snapshot/(?P<snapshot_id>[0-9a-f-]{36})/rapport/$', views_risk_snapshot.risiko_scope_snapshot_rapport, name='risiko_scope_snapshot_rapport'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/rapport/$', views_risiko.risiko_scope_rapport, name='risiko_scope_rapport'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/delete/$', views_risiko.risiko_scope_delete, name='risiko_scope_delete'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/matrise/$', views_risiko.risiko_matrise, name='risiko_matrise'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/scenario/(?P<sid>\d{1,8})/$', views_risiko.risiko_scenario_detail, name='risiko_scenario_detail'),
	re_path(r'^sikkerhet/risiko/collection/(?P<pk>\d{1,8})/$', views_risiko.risiko_scope_detail, name='risiko_scope_detail'),
	re_path(r'^sikkerhet/system_per_isk/$', views.isk_ansvarlig_for_system, name='isk_ansvarlig_for_system'),
	re_path(r'^sikkerhet/system_kit_vurderinger/$', views.rapport_kit_vurderinger_samlet, name='rapport_kit_vurderinger_samlet'),
	re_path(r'^sikkerhet/kritiske_funksjoner/$', views.system_kritisk_funksjon, name='system_kritisk_funksjon'),
	re_path(r'^sikkerhet/leverandortilgang/$', views.leverandortilgang, name='leverandortilgang'),
	re_path(r'^sikkerhet/leverandortilgang/(?P<valgt_gruppe>[-._a-zA-Z0-9\s]{2,100})/$', views.leverandortilgang, name='leverandortilgang_detaljer'),
	re_path(r'^sikkerhet/ad/driftbrukere/$', views.rapport_ad_driftbrukere, name='rapport_ad_driftbrukere'),
	re_path(r'^sikkerhet/ad/testbrukere/$', views.rapport_ad_testbrukere, name='rapport_ad_testbrukere'),
	re_path(r'^sikkerhet/ad/servicebrukere/$', views.rapport_servicekontoer, name='rapport_servicekontoer'),
	re_path(r'^sikkerhet/ukjente_brukere/$', views.rapport_ad_ukjente_brukere, name='rapport_ad_ukjente_brukere'),
	re_path(r'^sikkerhet/tbrukere/$', views.tbrukere, name='tbrukere'),
	re_path(r'^sikkerhet/ad/spn/$', views.alle_spn, name='alle_spn'),
	re_path(r'^sikkerhet/ad/ukjente_identer/grupper/$', views.rapport_ukjente_identer_grupper, name='rapport_ukjente_identer_grupper'),
	re_path(r'^sikkerhet/ad/ukjente_identer/$', views.rapport_ukjente_identer, name='rapport_ukjente_identer'),
	re_path(r'^sikkerhet/ad/trustedfordelegation/$', views.rapport_trusted_delegation, name="rapport_trusted_delegation"),
	re_path(r'^sikkerhet/bloodhound/$', views_bloodhound.sikkerhet_bloodhound, name='sikkerhet_bloodhound'),
	re_path(r'^sikkerhet/bloodhound/status/$', views_bloodhound.sikkerhet_bloodhound_legacy_redirect),
	re_path(r'^sikkerhet/bloodhound/findings/$', views_bloodhound.sikkerhet_bloodhound_legacy_redirect),
	re_path(r'^sikkerhet/device_code_logins/$', views.sikkerhet_device_code_logins, name='sikkerhet_device_code_logins'),
	re_path(r'^sikkerhet/device_code_logins/sanntid/$', views.sikkerhet_device_code_logins_sanntid, name='sikkerhet_device_code_logins_sanntid'),
	re_path(r'^sikkerhet/varsling_virksomheter/$', views.sikkerhet_varsling_virksomheter, name='sikkerhet_varsling_virksomheter'),



	# Azure
	re_path(r'^rapport/startside/$', views.rapport_startside, name='rapport_startside'),
	re_path(r'^rapport/named_locations/$', views.rapport_named_locations, name='rapport_named_locations'),
	re_path(r'^rapport/azure/keys/expired/$', views.azure_application_keys_expired, name='azure_application_keys_expired'),
	re_path(r'^rapport/azure/keys/expiring/$', views.azure_application_keys_soon, name='azure_application_keys_soon'),
	re_path(r'^rapport/azure/keys/active/$', views.azure_application_keys_active, name='azure_application_keys_active'),
	re_path(r'^rapport/azure/applications/$', views.azure_applications, name='azure_applications'),
	re_path(r'^rapport/azure/user_consents/$', views.azure_user_consents, name='azure_user_consents'),
	re_path(r'^rapport/ad/adgrupper/$', views.rapport_ad_adgrupper, name='rapport_ad_adgrupper'),
	re_path(r'^rapport/hovedkategorier/subkategorier/$', views.alle_systemkategorier, name='alle_systemkategorier'),
	re_path(r'^rapport/hovedkategorier/subkategorier/bytt_kategori/(?P<fra>\d{1,8})/(?P<til>\d{1,8})/$', views.bytt_kategori, name='bytt_kategori'),
	re_path(r'^rapport/hovedkategorier/subkategorier/uten_kategori/$', views.uten_systemkategori, name='uten_systemkategorier'),
	re_path(r'^rapport/hovedkategorier/subkategorier/(?P<pk>\d{1,8})/$', views.systemkategori, name='systemkategori'),
	re_path(r'^rapport/azure/conditional_access/rules/(?P<pk>[0-9a-fA-F-]{36})/$', views.rapport_conditional_access_rules, name="rapport_conditional_access_rule"),
	re_path(r'^rapport/azure/conditional_access/rules/$', views.rapport_conditional_access_rules, name="rapport_conditional_access_rules"),
	re_path(r'^rapport/azure/conditional_access/overview/$', views.rapport_conditional_access_overview, name="rapport_conditional_access_overview"),
	re_path(r'^rapport/azure/conditional_access/changes/$', views.rapport_conditional_access_changes, name="rapport_conditional_access_changes"),
	# 2026-10-02: Generic named locations detail list (distinct from public country colour map).
	re_path(r'^rapport/azure/named_locations/$', views.rapport_azure_named_locations, name="rapport_azure_named_locations"),




	re_path(r'^systemer/informasjonsbehandling/$', views.system_informasjonsbehandling, name='system_informasjonsbehandling'),
	re_path(r'^systemer/los_struktur/$', views.system_los_struktur, name='system_los_struktur_indeks'),
	re_path(r'^systemer/los_struktur/(?P<pk>\d{1,8})/$', views.system_los_struktur, name='system_los_struktur'),
	re_path(r'^systemer/domener/alle/$', views.alle_systemurler, name='alle_systemurler'),
	re_path(r'^systemer/prioriteringer/$', views.rapport_prioriteringer, name='rapport_prioriteringer'),
	re_path(r'^systemer/endoflife/$', views.systemer_EOL, name='systemer_EOL'),
	re_path(r'^systemer/utfaset/$', views.systemer_utfaset, name='systemer_utfaset'),
	re_path(r'^systemer/vurderinger/$', views.systemer_vurderinger, name='systemer_vurderinger'),
	re_path(r'^systemer/forvalteroversikt/$', views.alle_systemer_forvaltere, name='alle_systemer_forvaltere'),
	re_path(r'^systemer/hovedkategorier/alle/$', views.alle_hovedkategorier, name='alle_hovedkategorier'),
	re_path(r'^systemer/mangler_system/$', views.systemer_uten_driftsmodell, name='systemer_uten_driftsmodell'),
	re_path(r'^systemer/via_citrix/$', views.systemer_citrix, name='systemer_citrix'),
	re_path(r'^systemer/systemer/forsomt/$', views.rapport_systemer_forsomt, name="rapport_systemer_forsomt"),
	re_path(r'^systemer/leverandorland/$', views.rapport_systemer_leverandor_land, name='rapport_systemer_leverandor_land'),
	re_path(r'^systemer/leverandor/$', views.alle_leverandorer, name='alle_leverandorer'),
	re_path(r'^systemer/leverandor/(?P<pk>\d{1,8})/$', views.leverandor, name='leverandor'),
	# 2026-11-05: Overview at /systemer/driftsmodell/; /alle/ kept as permanent redirect for old links.
	re_path(r'^systemer/driftsmodell/$', views.alle_driftsmodeller, name='alle_driftsmodeller'),
	re_path(r'^systemer/driftsmodell/alle/$', RedirectView.as_view(pattern_name='alle_driftsmodeller', permanent=True)),
	re_path(r'^systemer/driftsmodell/(?P<pk>\d{1,8})/$', views.detaljer_driftsmodell, name='detaljer_driftsmodell'),
	re_path(r'^systemer/programvare/alle/$', views.alle_programvarer_optimized, name='alle_programvarer'),
	re_path(r'^systemer/programvare/(?P<pk>\d{1,8})/$', views.programvaredetaljer, name='programvaredetaljer'),
	re_path(r'^systemer/programvare/bruk/(?P<pk>\d{1,8})/$', views.programvarebruksdetaljer, name='programvarebruksdetaljer'),
	re_path(r'^systemer/programvare/bruk/registrer_bruk/(?P<programvare>\d{1,8})/$', views.registrer_bruk_programvare, name='registrer_bruk_programvare'),
	re_path(r'^systemer/tjenester/oversikt/$', views.tjenester_oversikt, name="tjenester_oversikt"),
	re_path(r'^systemer/tjenester/detaljer/(?P<pk>\d{1,8})/$', views.tjeneste_detaljer, name="tjeneste_detaljer"),
	re_path(r'^systemer/alle/$', views.alle_systemer, name='alle_systemer'),
	re_path(r'^systemer/pakket/$', views.systemer_pakket, name='systemer_pakket'),
	re_path(r'^systemer/graph_layout/(?P<pk>\d{1,8})/$', views.system_save_graph_layout, name='system_save_graph_layout'),
	re_path(r'^systemer/graph_lock/(?P<pk>\d{1,8})/$', views.system_toggle_graph_lock, name='system_toggle_graph_lock'),
	re_path(r'^systemer/detaljer/(?P<pk>\d{1,8})/$', views.systemdetaljer, name='systemdetaljer'),
	re_path(r'^systemer/detaljer/(?P<pk>\d{1,8})/informasjonskategorier/$', views_informasjonskategori.system_lagre_informasjonskategorier, name='system_lagre_informasjonskategorier'),
	# 2026-10-12: Inline save for GodkjentElektroniskArkiv (separate from change_system).
	re_path(r'^systemer/detaljer/(?P<pk>\d{1,8})/godkjent-elektronisk-arkiv/$', views.system_lagre_godkjent_elektronisk_arkiv, name='system_lagre_godkjent_elektronisk_arkiv'),
	# 2026-11-01: Inline edit of Systemeier/Systemforvalter (virksomhet + persons) on systemdetaljer.
	re_path(r'^systemer/detaljer/(?P<pk>\d{1,8})/lagre-eierskap/$', views.system_lagre_eierskap, name='system_lagre_eierskap'),
	re_path(r'^systemer/detaljer/(?P<pk>\d{1,8})/virksomhet-sok/$', views.system_virksomhet_sok, name='system_virksomhet_sok'),
	re_path(r'^systemer/detaljer/(?P<pk>\d{1,8})/enhet-sok/$', views.system_enhet_sok, name='system_enhet_sok'),
	re_path(r'^systemer/detaljer/(?P<pk>\d{1,8})/ansvarlig-sok/$', views.system_ansvarlig_sok, name='system_ansvarlig_sok'),
	re_path(r'^systemer/detaljer/(?P<pk>\d{1,8})/ansvarlig-opprett/$', views.system_ansvarlig_opprett, name='system_ansvarlig_opprett'),
	re_path(r'^systemer/bruk/$', views.mine_systembruk, name='mine_systembruk'),
	re_path(r'^systemer/bruk/(?P<pk>\d{1,8})/$', views.bruksdetaljer, name='bruksdetaljer'),
	re_path(r'^systemer/bruk/(?P<pk>\d{1,8})/informasjonskategorier/$', views_informasjonskategori.systembruk_lagre_informasjonskategorier, name='systembruk_lagre_informasjonskategorier'),
	# 2026-10-15: Inline edit save/search for SystemBruk Initiell + Vurderinger on bruksdetaljer.
	# 2026-12-17: Move SystemBruk to another System (search + save) on bruksdetaljer.
	re_path(r'^systemer/bruk/(?P<pk>\d{1,8})/lagre-initiell/$', views.systembruk_lagre_initiell, name='systembruk_lagre_initiell'),
	re_path(r'^systemer/bruk/(?P<pk>\d{1,8})/lagre-vurderinger/$', views.systembruk_lagre_vurderinger, name='systembruk_lagre_vurderinger'),
	re_path(r'^systemer/bruk/(?P<pk>\d{1,8})/ansvarlig-sok/$', views.systembruk_ansvarlig_sok, name='systembruk_ansvarlig_sok'),
	re_path(r'^systemer/bruk/(?P<pk>\d{1,8})/ansvarlig-opprett/$', views.systembruk_ansvarlig_opprett, name='systembruk_ansvarlig_opprett'),
	re_path(r'^systemer/bruk/(?P<pk>\d{1,8})/system-sok/$', views.systembruk_system_sok, name='systembruk_system_sok'),
	re_path(r'^systemer/bruk/(?P<pk>\d{1,8})/flytt-system/$', views.systembruk_flytt_system, name='systembruk_flytt_system'),
	re_path(r'^systemer/bruk/(?P<pk>\d{1,8})/slaa-sammen/$', views.systembruk_slaa_sammen, name='systembruk_slaa_sammen'),
	re_path(r'^systemer/bruk/registrer_bruk/(?P<system>\d{1,8})/$', views.registrer_bruk, name='registrer_bruk'),
	# 2026-09-15: Arkivoverføring – bulk from system details; edit/delete single row.
	# 2026-11-01: Optional systembruk API for mottatt-retning create form.
	re_path(r'^systemer/arkivoverforing/ny/(?P<system>\d{1,8})/$', views.arkivoverforing_bulk_create, name='arkivoverforing_bulk_create'),
	re_path(r'^systemer/arkivoverforing/(?P<pk>\d{1,8})/endre/$', views.arkivoverforing_edit, name='arkivoverforing_edit'),
	re_path(r'^systemer/arkivoverforing/(?P<pk>\d{1,8})/slett/$', views.arkivoverforing_delete, name='arkivoverforing_delete'),
	# 2026-09-15: Dynamic mottakersystem search for arkivoverføring forms.
	re_path(r'^systemer/arkivoverforing/api/systemer/sok/$', views.api_arkivoverforing_systemer_sok, name='api_arkivoverforing_systemer_sok'),
	re_path(r'^systemer/arkivoverforing/api/systembruk/(?P<system>\d{1,8})/$', views.api_arkivoverforing_systembruk, name='api_arkivoverforing_systembruk'),
	re_path(r'^systemer/dokumentasjonsforvaltning/$', views.dokumentasjonsforvaltning, name='dokumentasjonsforvaltning'),
	# 2026-11-04: Moved from /tools/; rename label «Godkjente digitale arkiv».
	re_path(r'^systemer/godkjente-digitale-arkiv/$', views.tool_elektronisk_arkiv_godkjenninger, name='godkjente_digitale_arkiv'),
	# 2026-11-04: Archive report – livsløp, OKA, approval, migrations, virksomhetsbruk.
	re_path(r'^systemer/arkiv-rapport/$', views.rapport_arkiv, name='rapport_arkiv'),
	re_path(r'^systemer/informasjonskategorier/$', views_informasjonskategori.oka_oversikt, name='oka_oversikt'),
	re_path(r'^systemer/informasjonskategorier/sok/$', views_informasjonskategori.api_informasjonskategorier_sok, name='api_informasjonskategorier_sok'),
	re_path(r'^systemer/systemklassifisering/$', views.systemklassifisering_detaljer, name='systemklassifisering_tom'),
	re_path(r'^systemer/systemklassifisering/(?P<kriterie>[A-Z-_]{1,30})/$', views.systemklassifisering_detaljer, name='systemklassifisering_detaljer'),
	re_path(r'^systemer/systemtype/(?P<pk>\d{1,8})/$', views.systemtype_detaljer, name='systemtype_detaljer'),
	re_path(r'^systemer/systemtype/tom/$', views.systemtype_detaljer, name='systemtype_detaljer_mangler'),
	# 2026-06-19: bydelsbruk → cross-bydel matrix; gap report moved to bydelsbruk_ekskludert_oss.
	re_path(r'^systemer/bydelsbruk/$', views.systembruk_bydeler_oversikt, name='systembruk_bydeler'),
	re_path(r'^systemer/bydelsbruk_ekskludert_oss/$', views.systembruk_bydeler_ekskludert, name='systembruk_bydeler_ekskludert'),
	re_path(r'^systemer/vis_alle/$', views.systemer_vis_alle_optimized, name='systemer_vis_alle'),
	re_path(r'^systemer/ansvarlige/alle/$', views.alle_ansvarlige, name='alle_ansvarlige'),
	re_path(r'^systemer/ansvarlige/eksport/$', views.alle_ansvarlige_eksport, name='alle_ansvarlige_eksport'),
	#re_path(r'^ansvarlige/(?P<pk>\d{1,8})/$', views.ansvarlig, name='ansvarlig'),
	re_path(r'^systemer/avtaler/detaljer/(?P<pk>\d{1,8})/$', views.avtaledetaljer, name='avtaledetaljer'),
	re_path(r'^systemer/avtaler/databehandleravtale/virksomhet/(?P<pk>\d{1,8})/$', views.databehandleravtaler_virksomhet, name='databehandleravtaler_virksomhet'),


	re_path(r'^virksomhet/$', views.alle_virksomheter, name='alle_virksomheter'),
	re_path(r'^virksomhet/avtaler/(?P<virksomhet>\d{1,8})/$', views.alle_avtaler, name='avtalervirksomhet'),
	re_path(r'^virksomhet/domener/(?P<pk>\d{1,8})/$', views.virksomhet_urler, name='virksomhet_urler'),
	re_path(r'^virksomhet/alle_avtaler/$', views.alle_avtaler, name='alle_avtaler'),
	re_path(r'^virksomhet/kontaktinfo/$', views.alle_virksomheter_kontaktinfo, name='alle_virksomheter_kontaktinfo'),
	re_path(r'^virksomhet/alle/$', views.alle_virksomheter, name='alle_virksomheter_sidemeny'),
	# 2026-06-21: Added system_plattform and systembruk_forvalter figur routes.
	# 2026-12-22: Archive protocol before virksomhet/<pk>/ so the named path is not swallowed.
	re_path(r'^virksomhet/arkivprotokoll/(?P<pk>\d{1,8})/$', views.virksomhet_arkivprotokoll, name='virksomhet_arkivprotokoll'),
	# 2026-06-08: Graph/figur routes before virksomhet/<pk>/ – specific paths must match first.
	re_path(r'^virksomhet/graph_layout/(?P<pk>\d{1,8})/$', views.virksomhet_save_graph_layout, name='virksomhet_save_graph_layout'),
	re_path(r'^virksomhet/graph_lock/(?P<pk>\d{1,8})/$', views.virksomhet_toggle_graph_lock, name='virksomhet_toggle_graph_lock'),
	re_path(r'^virksomhet/figur/system_seksjon/(?P<pk>\d{1,8})/$', views.virksomhet_figur_system_seksjon, name='virksomhet_figur_system_seksjon'),
	re_path(r'^virksomhet/figur/system_plattform/(?P<pk>\d{1,8})/$', views.virksomhet_figur_system_plattform, name='virksomhet_figur_system_plattform'),
	re_path(r'^virksomhet/figur/systembruk_forvalter/(?P<pk>\d{1,8})/$', views.virksomhet_figur_systembruk_forvalter, name='virksomhet_figur_systembruk_forvalter'),
	re_path(r'^virksomhet/figur/system_avhengigheter/(?P<pk>\d{1,8})/$', views.virksomhet_figur_system_avhengigheter, name='virksomhet_figur_system_avhengigheter'),
	re_path(r'^virksomhet/(?P<pk>\d{1,8})/rediger-roller/$', views.virksomhet_rediger_roller, name='virksomhet_rediger_roller'),
	re_path(r'^virksomhet/(?P<pk>\d{1,8})/ansvarlig-sok/$', views.virksomhet_ansvarlig_sok, name='virksomhet_ansvarlig_sok'),
	re_path(r'^virksomhet/(?P<pk>\d{1,8})/ansvarlig-opprett/$', views.virksomhet_ansvarlig_opprett, name='virksomhet_ansvarlig_opprett'),
	re_path(r'^virksomhet/(?P<pk>\d{1,8})/lagre-roller/$', views.virksomhet_lagre_roller, name='virksomhet_lagre_roller'),
	re_path(r'^virksomhet/(?P<pk>\d{1,8})/$', views.virksomhet, name='virksomhet'),
	re_path(r'^virksomhet/tomepost/(?P<pk>\d{1,8})/$', views.tom_epost, name='tom_epost'),
	re_path(r'^virksomhet/vanlige_brukere/(?P<pk>\d{1,8})/$', views.ansatte_virksomhet, name='ansatte_virksomhet'),
	re_path(r'^virksomhet/passwdneverexpire/(?P<pk>\d{1,8})/$', views.passwdneverexpire, name='passwdneverexpire'),
	re_path(r'^virksomhet/ansvarlige/$', views.virksomhet_ansvarlige, name='virksomhet_ansvarlige'),
	re_path(r'^virksomhet/ansvarlige/(?P<pk>\d{1,8})/$', views.virksomhet_ansvarlige, name='virksomhet_ansvarlige_pk'),
	re_path(r'^virksomhet/min/$', views.min_virksomhet, name='min_virksomhet'),
	re_path(r'^virksomhet/arkivplan/(?P<pk>\d{1,8})/$', views.virksomhet_arkivplan, name='virksomhet_arkivplan'),
	re_path(r'^virksomhet/sertifikatmyndighet/$', views.sertifikatmyndighet, name='sertifikatmyndighet'),
	re_path(r'^virksomhet/systemkvalitet/(?P<pk>\d{1,8})/$', views.systemkvalitet_virksomhet, name='systemkvalitet_virksomhet'),
	re_path(r'^virksomhet/enhet/graf/(?P<pk>\d{1,8})/$', views.virksomhet_enheter, name='virksomhet_enheter'),
	# 2026-12-10: Avviklet systembruk as separate page under /virksomhet/systembruk/<pk>/avviklet/.
	# 2026-11-03: Index of all virksomheter' systembruk pages; pk route unchanged.
	re_path(r'^virksomhet/systembruk/$', views.alle_virksomheter_systembruk, name='alle_virksomheter_systembruk'),
	re_path(r'^virksomhet/systembruk/(?P<pk>\d{1,8})/$', views.all_bruk_for_virksomhet, name='all_bruk_for_virksomhet'),
	re_path(r'^virksomhet/systembruk/(?P<pk>\d{1,8})/avviklet/$', views.avviklet_bruk_for_virksomhet, name='avviklet_bruk_for_virksomhet'),
	re_path(r'^virksomhet/systemeforvalter/basis/$', views.systemer_virksomhet_ansvarlig_for, name='systemer_virksomhet_ansvarlig_for'),
	re_path(r'^virksomhet/systemeforvalter/basis/(?P<pk>\d{1,8})/$', views.systemer_virksomhet_ansvarlig_for, name='systemer_virksomhet_ansvarlig_for_pk'),
	re_path(r'^virksomhet/systemeransvarligfor/fip/(?P<pk>\d{1,8})/$', views.systemer_virksomhet_ansvarlig_for_fip, name='systemer_virksomhet_ansvarlig_for_fip'),
	re_path(r'^virksomhet/klienter/(?P<pk>\d{1,8})/$', views.klienter_hos_virksomhet, name='klienter_hos_virksomhet'),
	re_path(r'^virksomhet/sikkerhetsavvik/$', views.virksomhet_sikkerhetsavvik, name='virksomhet_sikkerhetsavvik'),
	re_path(r'^virksomhet/sikkerhetsavvik/(?P<pk>\d{1,8})/$', views.virksomhet_sikkerhetsavvik, name='virksomhet_sikkerhetsavvik_pk'),
	re_path(r'^virksomhet/leverandortilgang/(?P<pk>\d{1,8})/$', views.virksomhet_leverandortilgang, name='virksomhet_leverandortilgang'),
	re_path(r'^virksomhet/lokasjoner/(?P<pk>\d{1,8})/$', views.lokasjoner_hos_virksomhet, name='lokasjoner_hos_virksomhet'),
	#re_path(r'^virksomhet/tilgangsgrupper/$', views.virksomhet_adgruppe_detaljer, name='virksomhet_adgruppe_detaljer'),
	re_path(r'^virksomhet/systemer/forvalter/sikkerhetsvurderinger/$', views.virksomhet_forvalter_isk, name='virksomhet_forvalter_isk'),
	re_path(r'^virksomhet/systemer/forvalter/sikkerhetsvurderinger/(?P<pk>\d{1,8})/$', views.virksomhet_forvalter_isk, name='virksomhet_forvalter_isk_pk'),
	# 2026-12-18: Combined bruk/forvalter/drifter overview (after more specific systemer/forvalter routes).
	# 2026-12-18: UDE Excel system import (must be before bare systemer/<pk>/).
	re_path(r'^virksomhet/systemer/(?P<pk>\d{1,8})/import/$', views.virksomhet_systemer_import, name='virksomhet_systemer_import'),
	re_path(r'^virksomhet/systemer/$', views.virksomhet_systemer_oversikt, name='virksomhet_systemer_oversikt'),
	re_path(r'^virksomhet/systemer/(?P<pk>\d{1,8})/$', views.virksomhet_systemer_oversikt, name='virksomhet_systemer_oversikt_pk'),
	re_path(r'^virksomhet/drift/prioriteringer/$', views.drift_beredskap_redirect, name='drift_beredskap_redirect'),
	re_path(r'^virksomhet/drift/prioriteringer/(?P<pk>\d{1,8})/$', views.drift_beredskap, name='drift_beredskap'),
	#re_path(r'^virksomhet/drift/prioriteringer/(?P<pk>\d{1,8})/(?P<eier>\d{1,8})$', views.drift_beredskap, name='drift_beredskap_for_eier'),
	re_path(r'^virksomhet/systemerdrifter/$', views.driftsmodell_virksomhet, name='driftsmodell_virksomhet'),
	re_path(r'^virksomhet/systemerdrifter/(?P<pk>\d{1,8})/$', views.driftsmodell_virksomhet, name='driftsmodell_virksomhet_pk'),
	re_path(r'^virksomhet/driftsmodell/klassifisering/(?P<pk>\d{1,8})/$', views.driftsmodell_virksomhet_klassifisering, name='driftsmodell_virksomhet_klassifisering'),
	re_path(r'^virksomhet/vulnstats/virksomhet/$', views.vulnstats_virksomhet, name="vulnstats_virksomhet_liste"),
	re_path(r'^virksomhet/vulnstats/virksomhet/(?P<pk>\d{1,8})/$', views.vulnstats_virksomhet, name="vulnstats_virksomhet"),


	re_path(r'^cmdb/firewall/$', views.cmdb_firewall, name='cmdb_firewall'),
	re_path(r'^cmdb/statistikk/$', views.cmdb_statistikk, name='cmdb_statistikk'),
	re_path(r'^cmdb/per_virksomhet/$', views.cmdb_per_virksomhet, name='cmdb_per_virksomhet'),
	re_path(r'^cmdb/bs/alle/$', views.alle_cmdbref, name='alle_cmdbref_sok'),
	re_path(r'^cmdb/bs/detaljer/$', views.cmdb_bs_detaljer, name='cmdb_bs_detaljer'),
	re_path(r'^cmdb/bs/utfaset/$', views.cmdb_bskobling_utfaset, name='cmdb_bskobling_utfaset'),
	re_path(r'^cmdb/bs/koblet_ukjent/$', views.cmdb_bs_koblet_ukjent_plattform, name='cmdb_bs_koblet_ukjent_plattform'),
	re_path(r'^cmdb/bs/mangler_kobling/$', views.cmdb_bs_aktuelle_ikke_koblet, name='cmdb_bs_aktuelle_ikke_koblet'),
	re_path(r'^cmdb/bs/skjult_relevant/$', views.cmdb_bs_skjult_relevant, name='cmdb_bs_skjult_relevant'),
	re_path(r'^cmdb/bs/offering_mangler_kobling/$', views.cmdb_bs_mangler_kobling, name='cmdb_bs_mangler_kobling'),
	re_path(r'^cmdb/bs/servere_flere_offerings/$', views.cmdb_servere_flere_offerings, name='cmdb_servere_flere_offerings'),
	re_path(r'^cmdb/bs/disconnect/$', views.cmdb_bs_disconnect, name='cmdb_bs_disconnect'),
	re_path(r'^cmdb/(?P<pk>\d{1,8})/$', views.cmdb_bss, name='cmdb_bss'),
	re_path(r'^cmdb/server_sok/$', views.alle_servere, name='alle_servere'),
	re_path(r'^cmdb/eksponerte_servere/$', views.cmdb_internetteksponerte_servere, name='cmdb_internetteksponerte_servere'),
	re_path(r'^cmdb/klienter/$', views.alle_klienter, name='alle_klienter'),
	re_path(r'^cmdb/installert_programvare/$', views.cmdb_installert_programvare, name='cmdb_installert_programvare'),
	re_path(r'^cmdb/devicedetails/(?P<pk>\d{1,8})/$', views.cmdb_devicedetails, name='cmdb_devicedetails'),
	re_path(r'^cmdb/databaser/$', views.alle_databaser, name='alle_databaser'),
	re_path(r'^cmdb/ip/$', views.alle_ip, name='alle_ip'),
	re_path(r'^cmdb/dns/$', views.alle_dns, name='alle_dns'),
	re_path(r'^cmdb/dns/txt/$', views.dns_txt, name='dns_txt'),
	re_path(r'^cmdb/nettverk/$', views.alle_nettverk, name='alle_nettverk'),
	re_path(r'^cmdb/nettverk/(?P<pk>\d{1,8})/$', views.nettverk_detaljer, name='nettverk_detaljer'),
	re_path(r'^cmdb/nettverksenheter/$', views.alle_nettverksenheter, name='alle_nettverksenheter'),
	re_path(r'^cmdb/vip/$', views.alle_vip, name='alle_vip'),
	re_path(r'^cmdb/vip/(?P<pk>\d{1,8})/$', views.detaljer_vip, name='detaljer_vip'),
	re_path(r'^cmdb/device/sok/$', views.maskin_sok, name='maskin_sok'),
	re_path(r'^cmdb/backup/$', views.cmdb_backup_index, name='cmdb_backup_index'),
	re_path(r'^cmdb/adcs/$', views.cmdb_adcs_index, name='cmdb_adcs_index'),
	re_path(r'^cmdb/uten_backup/$', views.cmdb_uten_backup, name='cmdb_uten_backup'),
	re_path(r'^cmdb/lagring/$', views.cmdb_lagring_index, name='cmdb_lagring_index'),
	re_path(r'^cmdb/minne/$', views.cmdb_minne_index, name='cmdb_minne_index'),
	re_path(r'^cmdb/ad/citrix/apps/$', views.alle_citrixpub, name='alle_citrixpub_legacy'), # beholdes som redirect
	re_path(r'^cmdb/citrix/apps/detaljer/$', views.alle_citrixpub, name='alle_citrixpub'),
	re_path(r'^cmdb/citrix/apps/bruk/$', views.alle_citrixpub_bruk, name='alle_citrixpub_bruk'),
	# 2026-10-14: Citrix apps over time chart from ApplicationLog.
	re_path(r'^cmdb/citrix/apps/tid/$', views.rapport_citrix_apps_tid, name='rapport_citrix_apps_tid'),
	re_path(r'^cmdb/citrix/apps/(?P<pk>\d{1,8})/$', views.alle_citrixpub, name='citrixpub_for_system'),
	re_path(r'^cmdb/citrix/desktop_group/$', views.citrix_desktop_group, name='citrix_desktop_group'),
	re_path(r'^cmdb/citrix/mappings/$', views.citrix_mappings, name='citrix_mappings'),



	re_path(r'^tools/unique$', views.tool_unique_items, name='tool_unique_items'),
	re_path(r'^tools/compare$', views.tool_compare_items, name='tool_compare_items'),
	re_path(r'^tools/drift_users_not_in_list$', views.tool_drift_users_not_in_list, name='tool_drift_users_not_in_list'),
	re_path(r'^tools/users_by_email$', views.tool_users_by_email, name='tool_users_by_email'),
	re_path(r'^tools/docx2html$', views.tool_docx2html, name='tool_docx2html'),
	re_path(r'^tools/word_count$', views.tool_word_count, name='tool_word_count'),
	re_path(r'^tools/systemimport$', views.tool_systemimport, name='tool_systemimport'),
	re_path(r'^tools/csv_converter$', views.tool_csv_converter, name='tool_csv_converter'),
	re_path(r'^tools/ntfs$', views.tool_ntfs, name='tool_ntfs'),
	re_path(r'^tools/service_announcements$', views.tool_service_announcements, name='tool_service_announcements'),
	# Last tool-entry here
	re_path(r'^tools/', views.tools_index, name="tools_index"),


	# Alle API-er
	re_path(r'^systemer/behandlingsoversikt/api/$', views.behandlingsoversikt_api, name='behandlingsoversikt_api'), # Overføring av systemer til behandlingsoversikten
	re_path(r'^api/vav/akva/$', views.vav_akva_api, name='vav_akva_api'), # Overføring av data om systemer til VAV sitt AKVA-system
	re_path(r'^get-api/tilgangsgrupper/$', views.tilgangsgrupper_api_optimized, name='tilgangsgrupper_api'), # Brukes for å søke opp medlemmer av AD-grupper, flere brukere inkl. SYE
	# Sårbarhetsoversikten / vulnapp
	re_path(r'^api/vulnapp/ipsok/$', views.csirt_iplookup_api, name='csirt_iplookup_api'), # IP-oppslag fra vulnapp, returnerer CMDB-data og merker device som internett-eksponert
	re_path(r'^api/vulnapp/programvare/$', views.api_programvare_vulnapp, name='api_programvare_vulnapp'), # Brukes av vulnapp for å hente alle applikasjoner
	re_path(r'^api/vulnapp/known_exploited/$', views.api_known_exploited, name='api_known_exploited'), # VulnApp kaller denne for å laste opp CVE known exploited
	re_path(r'^api/bloodhound/upload/$', api_bloodhound.api_bloodhound_upload, name='api_bloodhound_upload'), # BloodHound collector tar.gz upload
	# system og tjenesteoversikt
	re_path(r'^api/systemer/$', views.api_systemer_optimized, name='api_systemer'), # Tjeneste- og systemoversikt
	re_path(r'^api/kiprotokoll/search/$', views.api_kiprotokoll_search, name='api_kiprotokoll_search'), # KI-protokoll søk (POST epost|virksomhet)
	re_path(r'^api/virksomheter/$', views.api_virksomheter, name='api_virksomheter'), # Tjeneste- og systemoversikt
	re_path(r'^api/systembruk/$', views.api_systembruk_optimized, name='api_systembruk'), # Tjeneste- og systemoversikt
	re_path(r'^api/systemtyper/$', views.api_systemtyper, name='api_systemtyper'), # Tjeneste- og systemoversikt
	re_path(r'^api/programvarer/$', views.api_programvarer, name='api_programvarer'), # Tjeneste- og systemoversikt
	re_path(r'^api/driftsplattformer/$', views.api_driftsplattformer, name='api_driftsplattformer'), # Tjeneste- og systemoversikt
	re_path(r'^api/leverandorer/$', views.api_leverandorer, name='api_leverandorer'), # Tjeneste- og systemoversikt
	re_path(r'^api/systemintegrasjoner/$', views.api_systemintegrasjoner_optimized, name='api_systemintegrasjoner'), # Tjeneste- og systemoversikt
	re_path(r'^api/los/$', views.api_los, name='api_los'), # Tjeneste- og systemoversikt
	re_path(r'^api/kritiske_funksjoner/$', views.api_kritiske_funksjoner, name='api_kritiske_funksjoner'), # Tjeneste- og systemoversikt
	re_path(r'^api/kritiske_kapabiliteter/$', views.api_kritiske_kapabiliteter, name='api_kritiske_kapabiliteter'), # Tjeneste- og systemoversikt
	re_path(r'^tjenestekatalogen/forvaltere/$', views.tjenestekatalogen_forvalter_api, name='tjenestekatalogen_forvalter_api'), # brukes av UKE/tjenestekatalogen. må sjekkes om faktisk i bruk
	re_path(r'^tjenestekatalogen/systemer/$', views.tjenestekatalogen_systemer_api, name='tjenestekatalogen_systemer_api'), # brukes av UKE/tjenestekatalogen. må sjekkes om faktisk i bruk
	re_path(r'^cmdb/api/$', views.cmdb_api, name='cmdb_api'), # UKE innhenting til faktureringsgrunnlag. Sporadisk bruk 2023/2024
	re_path(r'^cmdb/csirt_api/$', views.csirt_api, name='csirt_api'), # Ble brukt av vulnapp for å hente alle systemer, ikke i bruk
	re_path(r'^cmdb/api/kompass/$', views.cmdb_api_kompass, name='cmdb_api_kompass'), # Ble laget for å overføre business_service til Kompass, trolig ikke i bruk
	re_path(r'^systemer/api/$', views.systemer_api, name='systemer_api'), # API for systemer, ikke i bruk
	re_path(r'^virksomhet/(?P<virksomhet_pk>\d+)/excelapi/$', views.system_excel_api, name='system_excel_api'), # Generisk API for å koble til excel, trolig ikke i bruk
	re_path(r'^systemer/iga/api/$', views.iga_api, name='iga_api'), # API for IGA for systemdata, trolig ikke i bruk
	re_path(r'^get-api/tilganger/$', views.get_api_tilganger, name='get_api_tilganger'), # Returnere business services en e-postadresse er oppgitt ansvarlig for (via system). Ikke i bruk.


	# import og konvertering
	re_path(r'^import/groups/permissions/$', views_import.import_group_permissions, name='import_group_permissions'),
]
