# -*- coding: utf-8 -*-
# Change log:
# 2026-12-18: Hide organisatorisk systemeier; show Eier (personer) near forvalter; update forvalter labels (TEK 2026).
# 2026-12-18: LeverandorAdmin – show id/opprettet in list; orgnummer before kontaktpersoner.
# 2026-12-18: System admin – driftsplattform autocomplete; hide ikke_for_systemregistrering (+ avviklet).
# 2026-12-17: System admin add – intro text; systembruk link + nightly AD usage job.
# 2026-12-17: System admin add – intro text on what a system is and how to register.
# 2026-12-17: Allow assigning non-ordinary virksomhet as systemforvalter without Superbruker/root.
# 2026-12-10: System admin – systemforvalter (personer) stays in Obligatoriske but is not required.
# 2026-11-26: Driftsmodell.avviklet in admin; System FK dropdown excludes avviklede (keeps current).
# 2026-11-25: DriftsmodellAdmin – forvalter_kontaktpersoner_referanse (Ansvarlig M2M) in fieldset + autocomplete.
# 2026-12-18: System admin – lokal_unik_nokkel beside alias; searchable.
# 2026-11-11: System admin – driftsplattform beside systemnavn; risikovurdering under Grunnleggende.
# 2026-11-11: System admin – required fields in top fieldset «Obligatoriske opplysninger».
# 2026-11-11: Remove System.er_arkiv / dato from admin – electronic-archive approval only on GodkjentElektroniskArkiv.
# 2026-11-04: GodkjentElektroniskArkivAdmin – list lagrer_ikke_dokumentasjon.
# 2026-10-30: System admin – Systemklassifisering and Grensesnitt directly under systemnavn/alias.
# 2026-09-25: Sarbarhetssak admin – free-text oppgavestatus is searchable.
# 2026-09-25: Sarbarhetssak admin – vulnerability cases edited primarily in the sikkerhet UI.
# 2026-09-21: System admin – service_offerings back under basisdriftleverandor in Initiell registrering.
# 2026-09-21: System admin – Integrasjoner fieldset; dates under Arkiv; klassifisering+grensesnitt row; URL alone.
# 2026-09-21: System admin layout – alias beside systemnavn; compact alias widget; forvalter e-post/personer regrouped.
# 2026-09-21: Move System.service_offerings under kritisk_kapabilitet in Informasjonsbehandling fieldset.
# 2026-09-15: InformasjonsKategori (OKA) admin; System/SystemBruk assignment of leaf codes.
# 2026-10-12: GodkjentElektroniskArkivAdmin – electronic-archive approval (inline on systemdetaljer).
# 2026-11-01: ArkivOverforingAdmin – avsender_system, optional bruk, beskrivelse/henvisning.
# 2026-09-15: ArkivOverforingAdmin – archive transfer SystemBruk → System (fallback to app UI).
# 2026-09-14: SystemAdmin Arkiv fieldset; produksjonsformater multi-select (PDF, JPG, DOCX).
# 2026-09-14: Electronic-archive fields on their own admin rows so the approval date is visible.
# 2026-09-14: System.er_arkiv label and dato_godkjent_elektronisk_arkiv next to archive comment.
# 2026-09-14: SystemBruk tatt_i_bruk/avsluttet in fieldsets and list display for archive usage dates.
# 2026-08-19: AzureApplication admin filter on appRoleAssignmentRequired (Assignment required).
# 2026-07-09: RiskActivityLog admin – read-only append-only risk workflow log.
# 2026-07-07: InfobloxHost admin; NetworkContainer vlan_name/location_name/ip_helper in list/search.
# 2026-07-02: Rename RiskVirksomhetReadGroup → RiskVirksomhetGroup admin classes.
# 2026-07-02: virksomhet_read_only on group admin; participant_groups on RiskScope admin.
# 2026-06-30: RiskCriteriaConfig oppdatert_av autocomplete – avoid loading all users in admin dropdown.
# 2026-06-30: RiskCriteriaConfig admin – emergency JSON fallback for global akseptkriterier.
# 2026-07-01: RiskVirksomhetReadGroup admin for superuser fallback.
# 2026-06-30: RiskScopeMember inline; virksomhet on RiskScope replaces single eier.
# 2026-06-26: RiskScope eier list_filter uses RelatedOnlyFieldListFilter – avoids loading all ~85k users.
# 2026-06-26: RiskAction admin on scope; M2M scenarios for shared tiltak.
# 2026-06-24: RiskScope/RiskScenario/RiskAction admin for security risk module MVP.
# 2026-07-06: RiskFramework/Node admin – superuser-only; maler edited via UI or admin by systemadministrator.
# 2026-07-07: RiskSammenstilling.reader_groups in admin filter_horizontal.
# 2026-07-06: RiskSammenstilling admin; templates without virksomhet; removed framework M2M on groups.
# 2026-07-06: RiskFramework.virksomhet; framework M2M on RiskVirksomhetGroup admin.
# 2026-07-06: Risk framework admin for aggregation layer emergency access.
# 2026-06-23: BloodHoundFinding admin + snapshot analysis fields in list display.
# 2026-06-23: VirksomhetAdmin – intern_tjenesteleverandor list/filter/fieldset for manual flagging.
# 2026-06-23: System admin fieldset order – forvalter personer/avdeling swap; CMDB/citrix fields below forvaltning_epost.
# 2026-06-23: System admin requires systemforvalter (personer), livsløpstatus, driftsplattform – admin-only validation.
# 2026-06-22: Driftsmodell.er_saas and System.er_egenutviklet in admin fieldsets.
# 2026-06-21: Separate admin for Qualys risk acceptance rules (decoupled from basisdrift patching).
# 2026-06-21: Removed commented IpProtocol admin – model retired.
# 2026-06-21: Removed PRKvalg/PRKgruppe/PRKskjema admin – PRK form import retired.
# 2026-06-21: Removed UBW module admin registrations – feature retired.
# 2026-06-21: Removed ProgramvareBruk.programvareleverandor from admin – field removed from model.
# 2026-06-22: Removed Region admin and obsolete Driftsmodell fieldsets – model fields retired.
# 2026-06-21: Removed BehandlingerPersonopplysninger, DPIA, and related admin registrations.
from __future__ import unicode_literals
from django.contrib import admin
from django.contrib.admin.widgets import FilteredSelectMultiple
from django import forms
from django.db import models
from django.contrib import messages
from django.shortcuts import redirect
from simple_history.admin import SimpleHistoryAdmin
from django.db.models.functions import Lower
from django.utils.html import escape
from django.urls import reverse, NoReverseMatch
import csv
from django.db.models import Q
from django.http import HttpResponse
from django.contrib.admin.models import LogEntry, ADDITION, CHANGE, DELETION
from django.contrib.auth.models import User
from django.core.exceptions import ValidationError
from django.http import HttpResponseRedirect
from .models import *

def is_admin(request):
	return request.user.groups.filter(name="/DS-SYSTEMOVERSIKT_ADMINISTRATOR_ADMINISTRATOR").exists()


# https://gist.github.com/jeremyjbowers/e8d007446155c12033e6
def export_as_csv_action(description="Export selected objects as CSV file", fields=None, exclude=None, header=True):
	"""
	This function returns an export csv action
	'fields' and 'exclude' work like in django ModelForm
	'header' is whether or not to output the column names as the first row
	"""
	def export_as_csv(modeladmin, request, queryset):
		"""
		Generic csv export admin action.
		based on http://djangosnippets.org/snippets/1697/
		"""
		opts = modeladmin.model._meta
		field_names = set([field.name for field in opts.fields])

		if fields:
			fieldset = set(fields)
			field_names = field_names & fieldset

		elif exclude:
			excludeset = set(exclude)
			field_names = field_names - excludeset

		response = HttpResponse(content_type='text/csv')
		response['Content-Disposition'] = 'attachment; filename=%s.csv' % str(opts).replace('.', '_')
		response.write(u'\ufeff'.encode('utf8'))

		writer = csv.writer(response, quoting=csv.QUOTE_ALL)

		if header:
			writer.writerow(list(field_names))
		for obj in queryset:
			data = [str(getattr(obj, field)) for field in field_names]
			cleaned_data = []
			for value in data:
				if type(value) == str:
					value = value.replace("\r\n", " ").replace("\n", " ")
				cleaned_data.append(value)
			writer.writerow(cleaned_data)

		return response

	export_as_csv.short_description = description
	return export_as_csv


@admin.register(RequestLogs)
class RequestLogsAdmin(admin.ModelAdmin):
	list_display = ('path', 'source_ip', 'method', 'user', 'status_code', 'duration_ms', 'sql_queries', 'sql_time_ms', 'timestamp')
	list_filter = ('method', 'status_code', 'timestamp')
	search_fields = ('path', 'user')
	ordering = ('-timestamp',)


@admin.register(EpostMottakere)
class EpostMottakereAdmin(admin.ModelAdmin):
	list_display=('epost', 'utsending_id')


@admin.register(QualysVuln)
class QualysVulnAdmin(admin.ModelAdmin):
	list_display=('source', 'server', 'title', 'status', 'severity', 'known_exploited', 'first_seen', 'last_seen', 'public_facing', 'cve_info', 'result', 'os')
	search_fields = ('raw',)
	list_filter = ('severity', 'status', 'known_exploited', 'public_facing', 'os', 'first_seen', 'last_seen')
	autocomplete_fields = ('server',)
	def has_change_permission(self, request, obj=None):
		return False


@admin.register(QualysVulnBasisPatching)
class QualysVulnBasisPatchingAdmin(admin.ModelAdmin):
	list_display = ('title', 'opprettet', 'sist_oppdatert')
	search_fields = ('title',)
	readonly_fields = ('opprettet', 'sist_oppdatert')


@admin.register(QualysVulnRiskAcceptance)
class QualysVulnRiskAcceptanceAdmin(admin.ModelAdmin):
	list_display = ('title', 'opprettet', 'sist_oppdatert')
	search_fields = ('title',)
	readonly_fields = ('opprettet', 'sist_oppdatert')


@admin.register(Sarbarhetssak)
class SarbarhetssakAdmin(admin.ModelAdmin):
	list_display = ('cve', 'tittel', 'tiltakseier', 'saksstatus', 'opprettet', 'sist_oppdatert')
	list_filter = ('saksstatus', 'tiltakseier')
	search_fields = ('cve', 'tittel', 'saksreferanse', 'oppgavestatus')
	readonly_fields = ('opprettet', 'sist_oppdatert')


@admin.register(AzureUser)
class AzureUserAdmin(admin.ModelAdmin):
	list_display=search_fields=readonly_fields = ('sist_oppdatert', 'guid', 'userPrincipalName', 'displayName', 'mail')

@admin.register(AzureDirectoryRole)
class AzureDirectoryRoleAdmin(admin.ModelAdmin):
	list_display=search_fields=readonly_fields = ('sist_oppdatert', 'guid')

@admin.register(AzureGroup)
class AzureGroupAdmin(admin.ModelAdmin):
	list_display=search_fields=readonly_fields = ('sist_oppdatert', 'guid', 'description', 'displayName', 'onPremisesSamAccountName')


@admin.register(AzureUserConsents)
class AzureUserConsentsAdmin(admin.ModelAdmin):
	list_display=search_fields=readonly_fields = ('appId', 'appDisplayName', 'userId', 'userDisplayName', 'scopes')


@admin.register(AzureApplicationKeys)
class AzureApplicationKeysAdmin(admin.ModelAdmin):
	list_display = ('application_ref', 'key_id', 'display_name', 'key_type', 'key_usage', 'end_date_time')
	search_fields = ('key_id', 'display_name',)
	list_filter = ('key_type', 'key_usage', 'application_ref')
	autocomplete_fields = ('application_ref',)
	readonly_fields = ["key_id",]


@admin.register(AzureNamedLocations)
class AzureNamedLocationsAdmin(admin.ModelAdmin):
	list_display = ('active', 'displayName', 'sist_endret', 'isTrusted', 'ipRanges', 'countriesAndRegions', 'ipNamedLocation_id',)
	search_fields = ('displayName', 'ipNamedLocation_id',)
	readonly_fields = ['displayName', 'isTrusted', 'ipRanges', 'countriesAndRegions', 'ipNamedLocation_id', 'active', 'sist_endret',]



@admin.register(EntraIDConditionalAccessPolicies)
class EntraIDConditionalAccessPoliciesAdmin(admin.ModelAdmin):
	list_display = ('timestamp', 'modification', 'changes',)
	search_fields = ('json_policy',)
	readonly_fields = ['timestamp', 'modification', 'changes', 'json_policy',]


@admin.register(CitrixPublication)
class CitrixPublicationAdmin(admin.ModelAdmin):
	list_display = ('application_name', 'bruk_times_opened', 'bruk_unique_users', 'bruk_unique_departments', 'publikasjon_UUID', 'sone', 'publikasjon_active',)
	search_fields = ('publikasjon_UUID', 'publikasjon_json')
	list_filter = ('publikasjon_active', 'sone', 'type_vApp', 'type_nettleser', 'type_remotedesktop', 'type_produksjon', 'type_medlemmer')
	readonly_fields = [field.name for field in CitrixPublication._meta.fields]

@admin.register(AzureApplication)
class AzureApplicationAdmin(admin.ModelAdmin):
	list_display = ('displayName', 'servicePrincipalType', 'assigned_to', 'owner', 'tags','risikonivaa', 'createdDateTime', 'appId', 'objectId', 'sist_oppdatert',)
	search_fields = ('displayName', 'appId',)
	list_filter = ('risikonivaa', 'servicePrincipalType', 'appRoleAssignmentRequired')
	autocomplete_fields = ('requiredResourceAccess',)
	readonly_fields = [field.name for field in AzureApplication._meta.fields]

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('azure_applications', kwargs={}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('azure_applications', kwargs={}))
		return super().response_change(request, obj)

@admin.register(AzurePublishedPermissionScopes)
class AzurePublishedPermissionScopesAdmin(admin.ModelAdmin):
	list_display = ('value', 'permission_type', 'resourceAppId', 'resourceAppStr', 'isEnabled', 'sist_oppdatert', 'grant_type', 'adminConsentDisplayName', 'scope_id')
	search_fields = ('value', 'scope_id', 'resourceAppId', 'resourceAppStr')
	list_filter = ('grant_type', 'isEnabled',)


@admin.register(UserChangeLog)
class UserChangeLogAdmin(admin.ModelAdmin):
	list_display = ('event_type', 'message', 'opprettet',)
	search_fields = ('message',)
	list_filter = ('opprettet',)


@admin.register(RiskActivityLog)
class RiskActivityLogAdmin(admin.ModelAdmin):
	list_display = ('opprettet', 'event_type', 'user', 'scope', 'sammenstilling', 'framework', 'message')
	search_fields = ('message', 'event_type', 'user__username')
	list_filter = ('event_type', 'opprettet')
	readonly_fields = [f.name for f in RiskActivityLog._meta.get_fields() if f.name != 'id']

	def has_add_permission(self, request):
		return False

	def has_change_permission(self, request, obj=None):
		return False

	def has_delete_permission(self, request, obj=None):
		return request.user.is_superuser


@admin.register(Database)
class DatabaseAdmin(admin.ModelAdmin):
	list_display = ('navn',)
	search_fields = ('navn',)

	def get_ordering(self, request):
		return ['navn']


@admin.register(HRorg) 
class HRorgAdmin(admin.ModelAdmin):
	list_display = ('ou', 'hr_status', 'level', 'leder', 'virksomhet_mor', 'direkte_mor', 'virksomhetId', 'gateNavn', 'postnr')
	list_filter = ('level', 'hr_status', 'opprettet', 'virksomhet_mor')
	search_fields = ('ou', 'ouid')
	autocomplete_fields = ('leder', 'virksomhet_mor', 'direkte_mor')


@admin.register(NyeFunksjoner)
class NyeFunksjonerAdmin(admin.ModelAdmin):
	list_display = ('beskrivelse', 'tidspunkt', 'reverse_url',)


@admin.register(LOS)
class LOSAdmin(admin.ModelAdmin):
	list_display = ('verdi', 'unik_id', 'kategori_ref', 'active',)
	search_fields = ('verdi', 'parent_id__verdi',)
	autocomplete_fields = ('kategori_ref', 'parent_id', 'buffer_alle_tema',)
	list_filter = ('active',)

	def get_queryset(self, request):
		qs = super().get_queryset(request)
		return qs.filter(~Q(parent_id=None)) # ønsker ikke hovedtema. Hovedtema har ikke noen parent.


@admin.register(virtualIP)
class virtualIPAdmin(admin.ModelAdmin):
	list_display = ('vip_name', 'pool_name', 'ip_address', 'port', 'hitcount',)
	search_fields = ('vip_name', 'pool_name', 'ip_address',)
	list_filter = ('port', )


@admin.register(VirtualIPPool)
class VirtualIPPoolAdmin(admin.ModelAdmin):
	list_display = ('pool_name', 'ip_address', 'port', 'server')
	search_fields = ('pool_name', 'ip_address',)
	list_filter = ('port', 'vip',)
	autocomplete_fields = ('vip', 'server',)


@admin.register(NetworkContainer)
class NetworkContainerAdmin(admin.ModelAdmin):
	list_display = ('ip_address', 'subnet_mask', 'sist_oppdatert', 'disabled', 'network_zone', 'network_zone_description', 'comment', 'locationid', 'location_name', 'orgname', 'vlanid', 'vlan_name', 'vrfname', 'netcategory', 'ip_helper')
	search_fields = ('ip_address', 'comment', 'orgname', 'locationid', 'vlan_name', 'location_name', )
	list_filter = ('disabled', 'netcategory', 'network_zone',)


@admin.register(InfobloxHost)
class InfobloxHostAdmin(admin.ModelAdmin):
	list_display = ('network_ip', 'record_type', 'fqdn', 'mac_address', 'orgname', 'locationid', 'disabled', 'sist_oppdatert')
	search_fields = ('fqdn', 'mac_address', 'network_ip__ip_address', 'orgname', 'comment')
	list_filter = ('record_type', 'disabled',)


@admin.register(NetworkIPAddress)
class NetworkIPAddressAdmin(admin.ModelAdmin):
	list_display = ('ip_address', 'sist_oppdatert', 'ip_address_integer', 'ant_servere', 'ant_dns', 'ant_vlan', 'ant_viper', 'ant_pools')
	search_fields = ('ip_address',)
	autocomplete_fields = ('servere', 'viper', 'dns', 'vlan', 'vip_pools',)



@admin.register(DNSrecord)
class DNSrecordAdmin(admin.ModelAdmin):
	list_display = ('sist_oppdatert', 'dns_name', 'dns_type', 'dns_domain', 'ip_address', 'dns_target', 'ttl',)
	search_fields = ('dns_name', 'ip_address', 'dns_target',)
	list_filter = ('dns_type', 'sist_oppdatert',)



from django.contrib.admin import SimpleListFilter
from django.db.models import Q
class SystemList(SimpleListFilter):
	title = "System"
	parameter_name = "systemer"
	def lookups(self, request, model_admin):
		return ((system.id, system.systemnavn) for system in System.objects.filter(~Q(sikkerhetstest_systemer=None)))

	def queryset(self, request, queryset):
		return queryset.filter(systemer=self.value()) if self.value() else queryset

@admin.register(Sikkerhetstester)
class SikkerhetstesterAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('dato_rapport', 'vis_systemer', 'type_test', 'testet_av', 'notater')
	list_filter = ('dato_rapport', SystemList)
	autocomplete_fields = ('systemer', 'testet_av')


	def vis_systemer(self, obj):
		return ", ".join([s.systemnavn for s in obj.systemer.all()[0:5]])
	vis_systemer.short_description = "Systemer testet (5 første)"

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.systemer.all()[0].pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.systemer.all()[0].pk}))
		return super().response_change(request, obj)


	fieldsets = (
			('Registrering', {
				'fields': (
					'dato_rapport',
					'type_test',
					'systemer',
					'testet_av',
					'notater',
				),
			}),
			('Utfaset', {
				'classes': ('collapse',),
				'fields': (
					'rapport',
				),
			}),
		)


@admin.register(Autorisasjonsmetode)
class AutorisasjonsmetodeAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('navn', 'definisjon')
	search_fields = ('navn',)

	def get_ordering(self, request):
		return ['navn']


@admin.register(Leverandortilgang)
class AutorisasjonsmetodeAdmin(SimpleHistoryAdmin):
	list_display = ('pk', 'systemer_vis', 'navn', 'kommentar', 'opprettet')
	search_fields = ('navn',)

	def formfield_for_manytomany(self, db_field, request, **kwargs):
		if db_field.name == "adgrupper":
			query = Q()
			from systemoversikt.views import LEVERANDORTILGANG_KJENTE_GRUPPER
			for term in LEVERANDORTILGANG_KJENTE_GRUPPER:
				query |= Q(distinguishedname__icontains=term)
				kwargs["queryset"] = ADgroup.objects.filter(query)
		return super().formfield_for_manytomany(db_field, request, **kwargs)

	filter_horizontal = (
		'adgrupper',
	)

	autocomplete_fields = (
		'systemer',
	)

	def get_ordering(self, request):
		return ['navn']

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('leverandortilgang'))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('leverandortilgang'))
		return super().response_change(request, obj)


@admin.register(SystemIntegration)
class SystemIntegrationAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('pk', 'source_system', 'destination_system', 'integration_type', 'personopplysninger', 'description',)
	search_fields = ('source_system.systemnavn', 'destination_system.systemnavn','description',)
	list_filter = ('integration_type', 'personopplysninger',)
	autocomplete_fields = ('source_system', 'destination_system',)

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.source_system.pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.source_system.pk}))
		return super().response_change(request, obj)


# 2026-10-12: Fallback admin; primary edit UI is inline on systemdetaljer.
@admin.register(GodkjentElektroniskArkiv)
class GodkjentElektroniskArkivAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = (
		'system',
		'godkjent',
		'lagrer_ikke_dokumentasjon',
		'dato_godkjent_elektronisk_arkiv',
		'henvisning_kort',
		'sist_oppdatert',
	)
	search_fields = (
		'system__systemnavn',
		'henvisning',
	)
	list_filter = ('godkjent', 'lagrer_ikke_dokumentasjon',)
	autocomplete_fields = ('system',)
	date_hierarchy = 'dato_godkjent_elektronisk_arkiv'

	@admin.display(description='Henvisning')
	def henvisning_kort(self, obj):
		tekst = (obj.henvisning or '').strip()
		if len(tekst) > 60:
			return tekst[:57] + '…'
		return tekst or '—'

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.system_id}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.system_id}))
		return super().response_change(request, obj)


# 2026-09-15: Fallback admin; primary create/edit UI is on systemdetaljer.
# 2026-11-01: Fields match system-level / optional virksomhet migration model.
@admin.register(ArkivOverforing)
class ArkivOverforingAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = (
		'pk',
		'avsender_system',
		'avsender_virksomhet',
		'mottaker_system',
		'dato_start',
		'dato_avsluttet',
		'beskrivelse',
	)
	search_fields = (
		'avsender_system__systemnavn',
		'avsender_bruk__brukergruppe__virksomhetsnavn',
		'avsender_bruk__brukergruppe__virksomhetsforkortelse',
		'mottaker_system__systemnavn',
		'beskrivelse',
		'henvisning_dokumentasjon',
	)
	list_filter = ('dato_start', 'dato_avsluttet')
	autocomplete_fields = ('avsender_system', 'avsender_bruk', 'mottaker_system')
	date_hierarchy = 'dato_start'

	@admin.display(description='Avsender virksomhet', ordering='avsender_bruk__brukergruppe')
	def avsender_virksomhet(self, obj):
		if obj.avsender_bruk_id:
			return obj.avsender_bruk.brukergruppe
		return 'Hele systemet'

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.avsender_system_id}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.avsender_system_id}))
		return super().response_change(request, obj)


# 2026-06-21: Tjeneste.systemer autocomplete – dynamic search instead of loading full M2M widget.
@admin.register(Tjeneste)
class TjenesteAdmin(SimpleHistoryAdmin):
	list_display = ('navn',)
	search_fields = ('navn',)
	autocomplete_fields = ('systemer',)


class SystemAdminForm(forms.ModelForm):
	# 2026-09-14: Checkbox multi-select for produksjonsformater instead of a JSON textarea.
	produksjonsformater = forms.MultipleChoiceField(
		choices=VALG_PRODUKSJONSFORMAT,
		required=False,
		widget=forms.CheckboxSelectMultiple,
		label="Produksjonsformater",
		help_text="Velg ett eller flere produksjonsformater systemet benytter.",
	)

	class Meta:
		model = System
		fields = '__all__'
		# 2026-09-21: Compact alias next to systemnavn – avoid default admin textarea (vLargeTextField 140px).
		widgets = {
			'alias': forms.Textarea(attrs={'rows': 2, 'cols': 40, 'class': 'vTextField'}),
		}

	def __init__(self, *args, **kwargs):
		super().__init__(*args, **kwargs)
		if self.instance and getattr(self.instance, 'produksjonsformater', None) is None:
			self.initial['produksjonsformater'] = []

	def clean_produksjonsformater(self):
		selected = self.cleaned_data.get('produksjonsformater') or []
		allowed_order = [kode for kode, _navn in VALG_PRODUKSJONSFORMAT]
		return [kode for kode in allowed_order if kode in selected]


@admin.register(System)
class SystemAdmin(SimpleHistoryAdmin):
	form = SystemAdminForm

	def formfield_for_foreignkey(self, db_field, request, **kwargs):
		if db_field.name == "driftsmodell_foreignkey":
			# 2026-12-18: Hide avviklet / ikke_for_systemregistrering; keep current if already set.
			# 2026-11-26: Hide avviklede platforms from assignment dropdown; keep current if already set.
			assignable = Q(avviklet=False, ikke_for_systemregistrering=False)
			qs = Driftsmodell.objects.filter(assignable)
			obj_id = getattr(request.resolver_match, 'kwargs', {}).get('object_id') if request.resolver_match else None
			if obj_id:
				current = System.objects.filter(pk=obj_id).values_list(
					'driftsmodell_foreignkey_id', flat=True
				).first()
				if current:
					qs = Driftsmodell.objects.filter(assignable | Q(pk=current))
			kwargs["queryset"] = qs.order_by('navn')
			# 2026-06-23: Required in admin only – model still allows null for legacy data.
			kwargs["required"] = True
		return super().formfield_for_foreignkey(db_field, request, **kwargs)

	def formfield_for_dbfield(self, db_field, request, **kwargs):
		formfield = super().formfield_for_dbfield(db_field, request, **kwargs)
		if db_field.name == "livslop_status":
			# 2026-06-23: Required in admin only – model still allows null for legacy data.
			formfield.required = True
		return formfield

	actions = [export_as_csv_action("CSV Eksport")]
	# 2026-12-18: Drop systemeier from list/filter – organisational owner phased out (TEK 2026).
	list_display = ('systemnavn', 'alias', 'lokal_unik_nokkel', 'kvalitetssikret', 'systemeierskapsmodell', 'livslop_status', 'systemforvalter', 'driftsmodell_foreignkey')
	search_fields = ('systemnavn', 'alias', 'lokal_unik_nokkel',)
	list_filter = ('autentiseringsteknologi', 'autentiseringsalternativer', 'database_in_use', 'database_supported', 'systemforvalter', 'sikkerhetsnivaa', 'systemtyper', 'livslop_status', 'driftsmodell_foreignkey', 'systemeierskapsmodell', 'strategisk_egnethet', 'funksjonell_egnethet', 'teknisk_egnethet', 'isolert_drift', 'er_egenutviklet')

	#readonly_fields = ['inv_konklusjon', 'inv_konklusjon_beskrivelse']

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('systemdetaljer', kwargs={'pk': obj.pk}))
		return super().response_change(request, obj)

	def get_ordering(self, request):
		return ['systemnavn']

	def get_fieldsets(self, request, obj=None):
		# 2026-12-17: Full registration guidance only on add; keep short required-fields note on change.
		fieldsets = list(super().get_fieldsets(request, obj))
		if obj is None and fieldsets:
			name, options = fieldsets[0]
			options = dict(options)
			# Prefill brukergruppe when opened with ?systemeier= from virksomhet pages.
			virksomhet_pk = request.GET.get('systemeier')
			systembruk_url = '/admin/systemoversikt/systembruk/add/'
			if virksomhet_pk and virksomhet_pk.isdigit():
				systembruk_url = '%s?brukergruppe=%s' % (systembruk_url, virksomhet_pk)
			options['description'] = self.SYSTEM_ADD_INTRO_HTML.format(
				systembruk_url=systembruk_url,
			)
			fieldsets[0] = (name, options)
		return fieldsets

	filter_horizontal = ('systemkategorier', 'informasjonsklassifisering', 'kritisk_kapabilitet', 'LOSref', 'service_offerings', 'citrix_publications',)
	autocomplete_fields = (
		# 2026-12-18: Dynamic search for driftsplattform instead of long select list.
		# 2026-12-18: Drop systemeier autocomplete – field hidden from fieldsets.
		'driftsmodell_foreignkey',
		'programvarer',
		'systemforvalter',
		#'LOSref',
		'systemforvalter_avdeling_referanse',
		'datautveksling_avleverer_til',
		'datautveksling_mottar_fra',
		'avhengigheter_referanser',
		'applikasjonsdriftleverandor',
		'basisdriftleverandor',
		'systemurl',
		'systemleverandor',
		'systemeier_kontaktpersoner_referanse',
		'systemforvalter_kontaktpersoner_referanse',
		'kontaktperson_innsyn',
		'systemtyper',
		'loggingalternativer',
		'autentiseringsteknologi',
		'autentiseringsalternativer',
		#'kritisk_kapabilitet',
		'database_supported',
		'database_in_use',
		'godkjente_bestillere',
		'enterprise_applicatons',
		'tilgangsgrupper_ad',
		'informasjonskategorier',
	)

	# 2026-12-17: Shown only on add – guides registration (system vs programvare, search, instance).
	# 2026-12-17: Mentions nightly AD-based systembruk job; link to systembruk/add.
	SYSTEM_ADD_INTRO_HTML = """
	<p><strong>Hva er et system?</strong><br>
	Et system er en tjeneste eller løsning virksomheten bruker eller forvalter – også nettbaserte/SaaS-løsninger der dere har kjøpt tilgang og logger inn via nettleser, selv om dere ikke drifter dem selv. Programvare som kjører på klient registreres som programvare, ikke som system. Leverandører er ikke systemer.</p>
	<p><strong>Før du registrerer</strong><br>
	Søk først i Kartoteket. Samme løsning er ofte allerede registrert – noen ganger flere ganger. Avklar om dere bruker <em>samme instans</em> som det som allerede ligger inne (da skal dere ikke opprette på nytt, men knytte virksomheten via <a href="{systembruk_url}">systembruk</a>), eller om det er en <em>ny/egen instans</em> som skal registreres som eget system.</p>
	<p><strong>Sentral informasjon ved nyregistrering</strong></p>
	<ul>
		<li><strong>Systemnavn</strong> – bruk gjenkjennelig navn; tidligere navn under alias</li>
		<li><strong>Driftsplattform</strong> – for generiske nettjenester: <em>generisk SaaS</em></li>
		<li><strong>Organisatorisk forvalter</strong> – den virksomheten som bør eie/fullføre registreringen. Er forvaltningen utenfor kommunen: <em>utenfor kommunen (EKSTERN)</em>. Er du usikker på hvem som forvalter: sett den du mener er mest sannsynlig; forvalter kan rette og fullføre detaljene senere</li>
		<li><strong>Livsløpsstatus</strong> – om systemet er under innføring, i normal drift, eller på vei til å bli utfaset</li>
	</ul>
	<p><strong>Etter lagring</strong><br>
	Registrer at virksomheten <em>bruker</em> systemet via <a href="{systembruk_url}">systembruk</a>. Har systemet tilhørende AD-tilgangsgrupper, oppdateres hvilke virksomheter som er brukere automatisk i en nattlig jobb basert på gruppemedlemskap. Det er viktigere å få systemet inn med riktig forvalter enn at alle detaljer er komplette fra første lagring.</p>
	<p>Disse feltene må fylles ut for å lagre systemet.</p>
	""".strip()

	fieldsets = (
		# 2026-11-11: Required fields at top; risikovurdering_behovsvurdering prefilled → Grunnleggende.
		('Obligatoriske opplysninger', {
			'description': 'Disse feltene må fylles ut for å lagre systemet.',
			'fields': (
				('systemnavn', 'driftsmodell_foreignkey'),
				# 2026-12-10: Keep personer in this fieldset for visibility, but do not require them.
				('systemforvalter', 'systemforvalter_kontaktpersoner_referanse'),
				'livslop_status',
			),
		}),
		('Grunnleggende opplysninger', {
			'description': '',
			'fields': (
				# 2026-09-21: Alias beside systemnavn; programvarer on its own row; forvalter personer/e-post regrouped.
				# 2026-12-18: lokal_unik_nokkel beside alias – optional key from virksomhet local catalogue.
				('alias', 'lokal_unik_nokkel'),
				# 2026-10-30: Systemklassifisering + Grensesnitt directly under systemnavn/alias for quicker initial fill-in.
				('systemeierskapsmodell', 'systemtyper'),
				'programvarer',
				('systemforvalter_avdeling_referanse', 'forvaltning_epost'),
				# 2026-12-18: Eier persons near forvalter; organisatorisk systemeier hidden (TEK 2026).
				'systemeier_kontaktpersoner_referanse',
				'godkjente_bestillere',
				'systembeskrivelse',
				'er_egenutviklet',
				('systemleverandor', 'systemleverandor_vedlikeholdsavtale',),
				('applikasjonsdriftleverandor', 'applikasjonsdrift_behov_databehandleravtale'),
				'basisdriftleverandor',
				# 2026-09-21: service_offerings next to basisdriftleverandor (CMDB link for systemprioritering).
				'service_offerings',
				# 2026-09-21: URL alone; dates/citrix/EA moved.
				'systemurl',
				'risikovurdering_behovsvurdering',
			),
		}),
		('Informasjonsbehandling og andre vurderinger', {
			'description': '',
			'fields': (
				('tilgjengelighetsvurdering', 'tilgjengelighet_periodisk_kritisk', 'tilgjengelighet_timer_til_kritisk', 'tilgjengelighet_kritiske_perioder'),
				('sikkerhetsnivaa', 'integritetsvurdering'),
				'informasjonsklassifisering',
				'kritisk_kapabilitet',
				'LOSref',
				('innsyn_innbygger', 'innsyn_ansatt'),
				'kontaktperson_innsyn',
				'dato_sist_ros',
				('url_risikovurdering', 'risikovurdering_tekst'),
				('teknisk_egnethet', 'funksjonell_egnethet'),
				'systemkategorier',
			)
		}),
		('Integrasjoner', {
			'description': '',
			'fields': (
				# 2026-09-21: Citrix and Microsoft service principals grouped before Arkiv.
				'citrix_publications',
				'enterprise_applicatons',
			),
		}),
		('Arkiv', {
			# 2026-11-11: Approval fields removed from System; edit via GodkjentElektroniskArkiv / systemdetaljer.
			'description': 'Opplysninger om systemet som elektronisk arkiv. Godkjenning som elektronisk arkiv redigeres på systemdetaljer (GodkjentElektroniskArkiv).',
			'fields': (
				# 2026-09-21: Lifecycle dates first in Arkiv – taken i bruk / utfasing before archive-specific fields.
				('dato_etablert', 'dato_end_of_life'),
				'produksjonsformater',
				'informasjonskategorier',
				'arkivkommentar',
			),
		}),
		('Brukerperspektivet og tilgangsstyring', {
			'fields': (
				('tilgangsgrupper_ad', 'antall_brukere'),
				'kontaktgruppe_url',
				'brukerdokumentasjon_url',
				'superbrukere',
			),
		}),
		('Leverandører og drift', {
			'fields': (
				'nokkelpersonell',
				'high_level_design_url',
				('autentiseringsteknologi', 'autentiseringsalternativer'),
				('legacy_klient_krever_smb', 'legacy_klient_krever_direkte_db'),
				('legacy_klient_krever_onprem_lisensserver', 'legacy_klient_autentisering'),
				'isolert_drift',
				('database_in_use', 'database_supported'),
				'low_level_design_url',
				'datamodell_url',
				'datasett_url',
				'api_url',
				'kildekode_url',
			),
		}),
		('Utfases', {
			'description': '<h3>Kun for oppslag. Dette vil bli avviklet</h3>',
			'classes': ('collapse',),
			'fields': (
				#'cmdbref',
				#'ibruk',
				'kjente_mangler',
				('klargjort_ny_sikkerhetsmodell'),
				'inv_konklusjon',
				'inv_konklusjon_beskrivelse',
				('avhengigheter_referanser','avhengigheter'),
				('datautveksling_mottar_fra', 'datautveksling_avleverer_til'),
				'systemtekniske_sikkerhetstiltak',
				'programvarekategori',
				'strategisk_egnethet',
				'selvbetjening',
				'kommentar',
				'konfidensialitetsvurdering',
				'loggingalternativer',
				'autorisasjon_differensiering_beskrivelse',
				'autorisasjon_differensiering_saksalder',
				'dataminimalisering',
				'sletting_av_personopplysninger',
				'funksjonalitet_kryptering',
				'anonymisering_pseudonymisering',
				'sikkerhetsmessig_overvaaking',
				'tjenestenivaa',
				'leveransemodell_fip',
				'informasjon_kvalitetssikret',
				'ibruk',
			),
		}),
	)

	def save_model(self, request, obj, form, change):
		# 2026-12-17: Non-ordinary virksomhet may be set as systemforvalter without Superbruker/root.
		from systemoversikt.views import user_can_assign_systemforvalter
		if not user_can_assign_systemforvalter(request.user, obj.systemforvalter):
			messages.warning(
				request,
				f'Du har ikke rettigheter til å registrere systemer for andre ordinære virksomheter. '
				f'Du tilhører {request.user.profile.virksomhet}. '
				f'Overføring til en ikke-ordinær virksomhet er tillatt.',
			)
			return HttpResponseRedirect(request.path)
		super().save_model(request, obj, form, change)



	def has_change_permission(self, request, obj=None):
		if obj:
			if request.user.is_superuser:
				# Avoid duplicate message
				if not hasattr(request, '_root_warning_shown'):
					messages.warning(request, 'Du er root og kan endre alt!')
					request._root_warning_shown = True
				return True
			if is_admin(request):
				#messages.warning(request, 'Du er superbruker')
				return True
			if request.user.has_perm('systemoversikt.change_system'):
				if obj.systemforvalter == request.user.profile.virksomhet:
					return True
				else:
					if not hasattr(request, '_tvers_virksomhet_warning_shown'):
						messages.warning(request, f'Du har ikke rettigheter til å endre systemer for andre virksomheter enn {request.user.profile.virksomhet.virksomhetsforkortelse}. Kun "superbrukere" har denne tilgangen.')
						request._tvers_virksomhet_warning_shown = True
					return False
			messages.warning(request, f'Du har ikke rettigheter til å endre systemer.')
			return False



@admin.register(Virksomhet)
class VirksomhetAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('virksomhetsforkortelse', 'virksomhetsnavn', 'resultatenhet', 'kan_representeres', 'ordinar_virksomhet', 'intern_tjenesteleverandor', 'orgnummer')
	search_fields = ('virksomhetsnavn', 'virksomhetsforkortelse')
	list_filter = ('resultatenhet', 'ordinar_virksomhet', 'intern_tjenesteleverandor')
	filter_horizontal = ('overordnede_virksomheter',)
	autocomplete_fields = (
		'informasjonssikkerhetskoordinator',
		'varslingsmottak_sikkerhet_ref',
		'personvernkoordinator',
		'arkitekturkontakter',
		'ikt_kontakt',
		'uke_kam_referanse',
		'autoriserte_bestillere_sertifikater',
		'autoriserte_bestillere_tjenester',
		'autoriserte_bestillere_tjenester_uke',
		'ks_fiks_admin_ref',
	)

	def get_ordering(self, request):
		return ['virksomhetsnavn']

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('virksomhet', kwargs={'pk': obj.pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('virksomhet', kwargs={'pk': obj.pk}))
		return super().response_change(request, obj)

	fieldsets = (
			('Initiell registrering', {
				'fields': (
					('virksomhetsnavn','orgnummer',),
					('virksomhetsforkortelse','gamle_virksomhetsforkortelser'),
					'ordinar_virksomhet',
					'intern_tjenesteleverandor',
					('overordnede_virksomheter','kan_representeres',),
					('resultatenhet',
					'office365'),
					'sertifikatfullmakt_avgitt_web',
					'autoriserte_bestillere_sertifikater',
					'intranett_url',
					'www_url',
				),
			}),
			('Organisatorisk', {
				'fields': (
					'ikt_kontakt',
					'personvernkoordinator',
					'informasjonssikkerhetskoordinator',
					'varslingsmottak_sikkerhet_ref',
					'arkitekturkontakter',
					'uke_kam_referanse',
					'ks_fiks_admin_ref',
					'autoriserte_bestillere_tjenester',
					'autoriserte_bestillere_tjenester_uke',
				),
			}),
			('GDPR / sikkerhet', {
				'classes': ('collapse',),
				'fields': (
					'styringssystem',
					'rutine_tilgangskontroll',
					'rutine_behandling_personopplysninger',
					'rutine_klage_behandling',
				),
			}),
		)

	def save_model(self, request, obj, form, change):
		# vi ønsker å begrense tilgang til å redigere virksomheter for andre virksomheter
		if not (request.user.is_superuser or is_admin(request)):
			if request.user.profile.virksomhet != obj:
				messages.warning(request, f"Du har ikke rettigheter til å registrere andre virksomheter. Du tilhører {request.user.profile.virksomhet}.")
				return HttpResponseRedirect(request.path)
		super().save_model(request, obj, form, change)

	def has_change_permission(self, request, obj=None):
		if obj:
			if request.user.is_superuser:
				# Avoid duplicate message
				if not hasattr(request, '_root_warning_shown'):
					messages.warning(request, 'Du er root og kan endre alt!')
					request._root_warning_shown = True
				return True
			if is_admin(request):
				#messages.warning(request, 'Du er superbruker')
				return True
			if request.user.has_perm('systemoversikt.change_virksomhet'):
				if request.user.profile.virksomhet == obj:
					return True
				else:
					messages.warning(request, f'Du har ikke rettigheter til å endre virksomhetsdetaljer for andre virksomheter enn {request.user.profile.virksomhet.virksomhetsforkortelse}. Kun "superbrukere" har denne tilgangen.')
					return False
			if not hasattr(request, '_virksomhet_warning_shown'):
				messages.warning(request, f'Du har ikke rettigheter til å endre virksomheter.')
				request._virksomhet_warning_shown = True
			return False


class SystemBrukInformasjonsKategoriInline(admin.TabularInline):
	model = SystemBrukInformasjonsKategori
	extra = 0
	autocomplete_fields = ('kategori',)
	fields = ('kategori', 'status', 'begrunnelse')


@admin.register(SystemBruk)
class SystemBrukAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('system', 'brukergruppe', 'tatt_i_bruk', 'avsluttet', 'kommentar', 'avtaletype', 'systemeierskap', 'kostnadersystem')
	search_fields = ('system__systemnavn', 'system__systembeskrivelse', 'kommentar', 'systemforvalter')
	list_filter = ('avtalestatus', 'avtale_kan_avropes', 'systemeierskapsmodell', 'brukergruppe')
	autocomplete_fields = ('brukergruppe', 'system', 'systemforvalter', 'systemeier_kontaktpersoner_referanse', 'systemforvalter_kontaktpersoner_referanse', 'avhengigheter_referanser')
	inlines = [SystemBrukInformasjonsKategoriInline]

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('all_bruk_for_virksomhet', kwargs={'pk': obj.brukergruppe.pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('all_bruk_for_virksomhet', kwargs={'pk': obj.brukergruppe.pk}))
		return super().response_change(request, obj)


	fieldsets = (
		('Initiell registrering', {
			'fields': (
				('brukergruppe', 'system'),
				('systemeier_kontaktpersoner_referanse'),
				('systemforvalter_kontaktpersoner_referanse', 'ibruk'),
				('tatt_i_bruk', 'avsluttet'),
				('kommentar', 'antall_brukere'), #reintrodusert 31.08.2020
				('url_risikovurdering', 'risikovurdering_tekst'),
				'dato_sist_ros',

			),
		}),
		('Vurderinger', {
			'fields': (
				('strategisk_egnethet', 'funksjonell_egnethet', 'teknisk_egnethet'),
				('konfidensialitetsvurdering', 'integritetsvurdering', 'tilgjengelighetsvurdering'),
			),
		}),
		('Avvikles', {
			'classes': ('collapse',),
			'fields': (
				'avtaletype',
				'avtalestatus',
				'kostnadersystem',
				'avtale_kan_avropes',
				'systemeierskap',
				'livslop_status',
				'systemforvalter',
				'avhengigheter_referanser',
				'avhengigheter',
				'driftsmodell_foreignkey',
				'systemeierskapsmodell',
				'programvarekategori',
			),
		})
	)


@admin.register(Oppdatering)
class OppdateringAdmin(admin.ModelAdmin):
	list_display = ('opprettet', 'sist_oppdatert', 'tidspunkt', 'kommentar', 'user')
	search_fields = ('kommentar',)
	autocomplete_fields = ('user',)



@admin.register(RapportGruppemedlemskaper)
class RapportGruppemedlemskaperAdmin(admin.ModelAdmin):
	list_display = ('kategori', 'beskrivelse', 'kommentar')
	autocomplete_fields = ('grupper', 'AND_grupper',)




@admin.register(Leverandor)
class LeverandorAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	# 2026-12-18: id/opprettet for sorting newest; orgnummer before adresse (kontaktpersoner).
	list_display = ('id', 'leverandor_navn', 'orgnummer', 'land', 'kontaktpersoner', 'opprettet')
	list_filter = ('land',)
	search_fields = ('leverandor_navn', 'orgnummer', 'notater')


	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('leverandor', kwargs={'pk': obj.pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('leverandor', kwargs={'pk': obj.pk}))
		return super().response_change(request, obj)

	def get_ordering(self, request):
		return ['leverandor_navn']


@admin.register(IntegrasjonKonfigurasjon)
class IntegrasjonKonfigurasjonAdmin(admin.ModelAdmin):
	list_display = ('kodeord', 'kilde', 'helsestatus', 'protokoll', 'informasjon', 'dato_sist_oppdatert', 'log_event_type', 'sp_filnavn', 'script_navn', 'url', 'frekvensangivelse', 'sist_status')
	readonly_fields = ('dato_sist_oppdatert', 'script_navn', 'sist_status')

@admin.register(AnsattID)
class AnsattIDAdmin(SimpleHistoryAdmin):
	list_display = ('ansattnr',)
	search_fields = ('ansattnr',)


@admin.register(Profile)
class ProfileAdmin(admin.ModelAdmin):
	list_display = ('user', 'ad_sist_oppdatert', 'lastLogonTimestamp', 'userPasswordExpiry','whenCreated', 'pwdLastSet', 'auth_methods_last_update', 'accountdisable', 'virksomhet', 'job_title', 'min_leder', 'auth_methods', 'ny365lisens', 'org_unit', 'usertype', 'from_prk', 'service_principal_name', 'adgrupper_antall', 'description')
	search_fields = ('user__username', 'job_title', 'auth_methods', 'user__first_name', 'user__last_name', 'description', 'user__email',)
	autocomplete_fields = ('user', 'ou', 'min_leder', 'virksomhet', 'virksomhet_innlogget_som', 'adgrupper', 'org_unit', 'ansattnr_ref', 'mail_enabled_groups')
	list_filter = ('usertype', 'ny365lisens', 'trusted_for_delegation', 'from_prk', 'whenCreated')


@admin.register(SystemUrl)
class SystemUrlAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('domene', 'eier', 'opprettet', 'https', 'vurdering_sikkerhetstest', 'maalgruppe', 'registrar')
	search_fields = ('domene',)
	list_filter = ('https', 'maalgruppe', 'opprettet', 'eier')
	autocomplete_fields = ('registrar', 'eier')

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('alle_systemurler'))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('alle_systemurler'))
		return super().response_change(request, obj)

	def get_ordering(self, request):
		return ['domene']


@admin.register(SystemKategori)
class SystemKategoriAdmin(SimpleHistoryAdmin):
	list_display = ('kategorinavn', 'definisjon')
	search_fields = ('kategorinavn', 'definisjon')
	list_filter = ('systemhovedkategori_systemkategorier',)

	def get_ordering(self, request):
		return ['kategorinavn']


@admin.register(Systemtype)
class SystemtypeAdmin(SimpleHistoryAdmin):
	list_display = ('kategorinavn', 'definisjon', 'har_url', 'er_infrastruktur', 'er_integrasjon',)
	search_fields = ('kategorinavn',)

	def get_ordering(self, request):
		return ['kategorinavn']


@admin.register(SystemHovedKategori)
class SystemHovedKategoriAdmin(SimpleHistoryAdmin):
	list_display = ('hovedkategorinavn', 'definisjon')
	search_fields = ('hovedkategorinavn', 'definisjon', 'subkategorier')
	filter_horizontal = ('subkategorier',)

	def get_ordering(self, request):
		return ['hovedkategorinavn']


@admin.register(Ansvarlig)
class AnsvarligAdmin(SimpleHistoryAdmin):
	list_display = ('brukernavn', 'brukers_brukernavn', 'cache_seksjon')
	search_fields = ('brukernavn__username', 'brukernavn__first_name', 'brukernavn__last_name', 'brukernavn__email')
	autocomplete_fields = ('brukernavn',)
	readonly_fields = ('cache_seksjon',)

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('virksomhet_ansvarlige'))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('virksomhet_ansvarlige'))
		return super().response_change(request, obj)

	def get_ordering(self, request):
		return ['brukernavn']

	def brukers_brukernavn(self, obj):
		return obj.brukernavn.username
	brukers_brukernavn.short_description = "Brukernavn"

	def brukers_navn(self, obj):
		return obj.brukernavn
	brukers_brukernavn.short_description = "Brukernavn"

	fieldsets = (
		('Obligatorisk', {
			'fields': (
				'brukernavn',
				'cache_seksjon',
				)
			}
		),
		('Utfases', {
			'classes': ('collapse',),
			'fields': (
				'kommentar',
				)
			}
		),
	)


@admin.register(Programvare)
class ProgramvareAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('programvarenavn', 'programvarebeskrivelse',)
	search_fields = ('programvarenavn', 'programvarebeskrivelse',)
	list_filter = ('programvaretyper', 'programvareleverandor',)
	filter_horizontal = ('programvareleverandor', 'kategorier',)

	def get_ordering(self, request):
		return ['programvarenavn']


	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('programvaredetaljer', kwargs={'pk': obj.pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('programvaredetaljer', kwargs={'pk': obj.pk}))
		return super().response_change(request, obj)

	autocomplete_fields = (
		'programvareleverandor',
		'programvaretyper',
		)

	fieldsets = (
		('Initiell registrering', {
			'fields': (
				'programvarenavn',
				'programvareleverandor',
				'programvarebeskrivelse',
				'til_cveoversikt_og_nyheter',
				'klargjort_ny_sikkerhetsmodell',
				'funksjonell_egnethet',
				'teknisk_egnethet',
				#'programvaretyper',
				'kategorier',
			),
		}),
		#('Utfases', {
		#	'classes': ('collapse',),
		#	'fields': (
		#		'programvarekategori',
		#		'alias',
		#		'livslop_status',
		#		'systemdokumentasjon_url',
		#		'strategisk_egnethet',
		#		'kommentar',
		#	),
		#}),
	)


admin.site.unregister(User)  # den er som standard registrert
@admin.register(User)
class UserAdmin(admin.ModelAdmin):
	list_display = (
				'username',
				'email',
				'first_name',
				'last_name',
				'is_active',
				'is_staff',
				'last_login',
			)
	search_fields = ('last_login', 'username', 'first_name', 'last_name', 'email')
	list_filter = (
				'is_superuser',
				'profile__accountdisable',
				'profile__passwd_notreqd',
				'profile__dont_req_preauth',
				'profile__trusted_for_delegation',
				'profile__not_delegated',
			)

	def has_usable_password(self, obj):
		return obj.has_usable_password()
	has_usable_password.short_description = "Admin usable passord"
	has_usable_password.boolean = True

	def accountdisable(self, obj):
		# her inverterer vi med vilje, og setter enabled i stedet for disabled
		return not obj.profile.accountdisable
	accountdisable.short_description = "AD: Account enabled"
	accountdisable.boolean = True

	def userPasswordExpiry(self, obj):
		return obj.profile.userPasswordExpiry
	userPasswordExpiry.short_description = "Passord utløper"

	def userNot_delegated(self, obj):
		return obj.profile.not_delegated
	userNot_delegated.short_description = "Delegated"
	userNot_delegated.boolean = True

	def userDont_req_preauth(self, obj):
		return obj.profile.dont_req_preauth
	userDont_req_preauth.short_description = "Require preauth"
	userDont_req_preauth.boolean = True

	def virksomhet(self, obj):
		return obj.profile.virksomhet
	virksomhet.short_description = "Virksomhet"

	def from_prk(self, obj):
		return obj.profile.from_prk
	from_prk.short_description = "Fra PRK?"
	from_prk.boolean = True

	def intern_person(self, obj):
		return not obj.profile.ekstern_ressurs
	intern_person.short_description = "Intern ressurs"
	intern_person.boolean = True

	def password_expired(self, obj):
		return not obj.profile.password_expired
	password_expired.short_description = "Aktivt passord"
	password_expired.boolean = True

	def evigvarende_passord(self, obj):
		return not obj.profile.dont_expire_password
	evigvarende_passord.short_description = "Passordutløp"
	evigvarende_passord.boolean = True


@admin.register(ProgramvareBruk)
class ProgramvareBrukAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('brukergruppe', 'programvare', 'kommentar')
	search_fields = ('programvare', 'kommentar')
	autocomplete_fields = ('brukergruppe', 'programvare', 'lokal_kontakt')

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('all_bruk_for_virksomhet', kwargs={'pk': obj.brukergruppe.pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('all_bruk_for_virksomhet', kwargs={'pk': obj.brukergruppe.pk}))
		return super().response_change(request, obj)

	fieldsets = (
			('Initiell registrering', {
				'fields': (
					'programvare',
					'brukergruppe',
					'ibruk',
					'antall_brukere',
					'lokal_kontakt',
					#('funksjonell_egnethet', 'teknisk_egnethet',),
					'kommentar',
				),
			}),
			#('Utfases', {
			#	'classes': ('collapse',),
			#	'fields': (
			#		'strategisk_egnethet',
			#		'livslop_status',
			#		'programvareeierskap',
			#		'avtaletype',
			#		'avtalestatus',
			#		'avtale_kan_avropes',
			#		'borger',
			#		'kostnader',
			#		'programvareleverandor',
			#	),
			#}),
	)


@admin.register(CMDBbackup)
class CMDBbackupAdmin(admin.ModelAdmin):
	list_display = ('device_str', 'device', 'source_type', 'environment', 'bss', 'backup_size_bytes', 'storage_size_bytes', 'backup_frequency', 'storage_policy',)
	search_fields = ('device_str', 'bss__navn')
	list_filter = ('environment', 'source_type', 'backup_frequency', 'storage_policy',)



@admin.register(CMDBRef)
class CMDBRefAdmin(admin.ModelAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('navn', 'parent_ref', 'environment', 'operational_status', 'service_classification', 'bss_external_ref', 'opprettet')
	search_fields = ('navn',)
	list_filter = ('environment', 'operational_status', 'service_classification', 'opprettet')

	def get_ordering(self, request):
		return ['navn']



@admin.register(CMDBbs)
class CMDBRefAdmin(admin.ModelAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('navn', 'operational_status', 'eksponert_for_bruker', 'ant_bss', 'ant_devices', 'ant_databaser', 'bs_external_ref', 'opprettet')
	search_fields = ('navn',)
	list_filter = ('eksponert_for_bruker', 'operational_status')
	readonly_fields = ('navn', 'operational_status', 'bs_external_ref',)
	autocomplete_fields = ()


	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('alle_cmdbref_sok'))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('alle_cmdbref_sok'))
		return super().response_change(request, obj)

	def get_ordering(self, request):
		return ['navn']

@admin.register(Fellesinformasjon)
class FellesinformasjonAdmin(admin.ModelAdmin):
	list_display = ('message', 'aktiv',)


@admin.register(APIKeys)
class APIKeysAdmin(admin.ModelAdmin):
	list_display = ('navn', 'kommentar', 'key', 'sist_oppdatert')


@admin.register(BloodHoundSnapshot)
class BloodHoundSnapshotAdmin(admin.ModelAdmin):
	list_display = (
		'snapshot_id',
		'received_at',
		'analysis_status',
		'finding_count',
		'count_users',
		'count_computers',
		'count_groups',
		'file_count',
		'status',
	)
	search_fields = ('snapshot_id',)
	list_filter = ('status', 'analysis_status')


@admin.register(BloodHoundFinding)
class BloodHoundFindingAdmin(admin.ModelAdmin):
	list_display = (
		'check_id',
		'severity',
		'principal_name',
		'target_name',
		'right_name',
		'snapshot',
		'user',
	)
	search_fields = ('principal_name', 'target_name', 'principal_sid', 'check_id')
	list_filter = ('check_id', 'severity', 'snapshot')
	raw_id_fields = ('snapshot', 'user')


@admin.register(Avtale)
class AvtaleAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('kortnavn', 'avtaletype', 'virksomhet', 'leverandor', 'leverandor_intern', 'avtalereferanse', 'dokumenturl')
	search_fields = ('kortnavn', 'beskrivelse', 'avtalereferanse')
	autocomplete_fields = ('avtaleansvarlig_seksjon', 'avtaleansvarlig', 'virksomhet', 'leverandor', 'intern_avtalereferanse', 'leverandor_intern', 'fornying_ekstra_varsling', 'for_system', 'for_driftsmodell',)
	filter_horizontal = ('avtaleansvarlig', 'for_system',)

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('avtalervirksomhet', kwargs={'virksomhet': obj.virksomhet.pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('avtalervirksomhet', kwargs={'virksomhet': obj.virksomhet.pk}))
		return super().response_change(request, obj)

	def get_ordering(self, request):
		return ['kortnavn']

	fieldsets = (
			('Om avtalen', {
				'fields': (
					('avtaletype', 'kortnavn'),
					('avtalereferanse', 'dokumenturl'),
				),
			}),
			('Avtaleparter', {
				'fields': (
					'virksomhet',
					('avtaleansvarlig_seksjon', 'avtaleansvarlig'),
					('leverandor', 'leverandor_intern'),
				),
			}),
			('Avtaleomfang', {
				'fields': (
					('for_system', 'for_driftsmodell'),
					'intern_avtalereferanse',
				),
			}),
			('Avtalefornying', {
				'fields': (
					'dato_signert',
					('fornying_dato', 'fornying_varsling_valg'),
					'fornying_ekstra_varsling',
				),
			}),
			('Kommentarer', {
				'fields': (
					'beskrivelse',
				),
			}),
		)


@admin.register(Driftsmodell)
class DriftsmodellAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	# 2026-11-26: avviklet in list/filter so soft-retired platforms stay manageable.
	# 2026-12-18: ikke_for_systemregistrering in list/filter for platforms excluded from System pickers.
	list_display = ('navn', 'kommentar', 'ansvarlig_virksomhet', 'type_plattform', 'avviklet', 'ikke_for_systemregistrering')
	list_filter = ('avviklet', 'ikke_for_systemregistrering', 'type_plattform', 'er_saas')
	search_fields = ('navn',)
	filter_horizontal = ('leverandor', 'underleverandorer', 'avtaler')
	# 2026-11-25: Person forvalter via Ansvarlig autocomplete (same as System).
	autocomplete_fields = ('ansvarlig_virksomhet', 'forvalter_kontaktpersoner_referanse', 'leverandor', 'applikasjonsdriftleverandor',)

	def get_search_results(self, request, queryset, search_term):
		queryset, may_have_duplicates = super().get_search_results(request, queryset, search_term)
		# 2026-12-18: System driftsplattform picker – exclude avviklet and ikke_for_systemregistrering.
		related = (request.GET.get('model_name') or '').lower()
		field_name = request.GET.get('field_name') or ''
		if related == 'system' and field_name == 'driftsmodell_foreignkey':
			queryset = queryset.filter(avviklet=False, ikke_for_systemregistrering=False)
		return queryset, may_have_duplicates

	def response_add(self, request, obj, post_url_continue=None):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('detaljer_driftsmodell', kwargs={'pk': obj.pk}))
		return super().response_add(request, obj, post_url_continue)

	def response_change(self, request, obj):
		if not any(header in ('_addanother', '_continue', '_popup') for header in request.POST):
			return redirect(reverse('detaljer_driftsmodell', kwargs={'pk': obj.pk}))
		return super().response_change(request, obj)

	def get_ordering(self, request):
		return ['sort_order', 'navn']

	fieldsets = (
			('Obligatorisk informasjon', {
				'fields': (
					('navn', 'sort_order'),
					'ansvarlig_virksomhet',
					'forvalter_kontaktpersoner_referanse',
					'leverandor',
					'underleverandorer',
					'applikasjonsdriftleverandor',
					'overordnet_plattform',
					'type_plattform',
					# 2026-12-18: ikke_for_systemregistrering beside other platform flags.
					('er_saas', 'utviklingsplattform', 'samarbeidspartner', 'avviklet', 'ikke_for_systemregistrering'),
					'avtaler',
					'kommentar',
				),
			}),
	)

	def save_model(self, request, obj, form, change):
		# vi ønsker å begrense tilgang til å redigere virksomheter for andre virksomheter
		if not (request.user.is_superuser or is_admin(request)):
			if request.user.profile.virksomhet != obj.ansvarlig_virksomhet:
				messages.warning(request, f"Du har ikke rettigheter til å endre på denne driftsmodellen. Du tilhører {request.user.profile.virksomhet}.")
				return HttpResponseRedirect(request.path)
		super().save_model(request, obj, form, change)

	def has_change_permission(self, request, obj=None):
		if obj:
			if request.user.is_superuser:
				# Avoid duplicate message
				if not hasattr(request, '_root_warning_shown'):
					messages.warning(request, 'Du er root og kan endre alt!')
					request._root_warning_shown = True
				return True
			if is_admin(request):
				#messages.warning(request, 'Du er superbruker')
				return True
			if request.user.has_perm('systemoversikt.change_virksomhet'):
				if request.user.profile.virksomhet == obj.ansvarlig_virksomhet:
					return True
				else:
					messages.warning(request, f'Du har ikke rettigheter til å endre plattformer for andre virksomheter enn {request.user.profile.virksomhet.virksomhetsforkortelse}. Kun "superbrukere" har denne tilgangen.')
					return False
			messages.warning(request, f'Du har ikke rettigheter til å endre plattformer.')
			return False


@admin.register(ADOrgUnit)
class ADOrgUnitAdmin(admin.ModelAdmin):
	list_display = ('ou', 'when_created', 'distinguishedname',)
	search_fields = ('distinguishedname',)
	#list_filter = ()


@admin.register(ADgroup)
class ADgroupAdmin(admin.ModelAdmin):
	list_display = ('common_name', 'display_name', 'mail', 'from_prk', 'membercount', 'memberofcount', 'description', 'sist_oppdatert', 'distinguishedname',)
	search_fields = ('distinguishedname', 'display_name', 'mail', 'member')
	list_filter = ('from_prk', 'opprettet', 'sist_oppdatert')
	autocomplete_fields = ('parent',)


@admin.register(WANLokasjon)
class WANLokasjonAdmin(admin.ModelAdmin):
	list_display = ('lokasjons_id', 'virksomhet', 'aksess_type', 'adresse', 'beskrivelse')
	search_fields = ('lokasjons_id', 'virksomhet', 'adresse', 'beskrivelse')
	list_filter = ('virksomhet',)


@admin.register(AutorisertBestiller)
class AutorisertBestillerAdmin(SimpleHistoryAdmin):
	list_display = ('person', 'dato_fullmakt')
	autocomplete_fields = ('person',)
	search_fields = ('person',)


@admin.register(CMDBdevice)
class CMDBdeviceAdmin(admin.ModelAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('comp_name', 'device_type', 'sist_oppdatert', 'client_model_id', 'client_sist_sett', 'client_last_loggedin_user', 'comp_ip_address', 'comp_os_readable', 'comp_ram', 'dns', 'vlan')
	search_fields = ('comp_name', 'comments', 'description')
	list_filter = ('comp_location', 'device_type', 'comp_os_readable', 'client_sist_sett',)
	autocomplete_fields = ('client_last_loggedin_user',)
	filter_horizontal = ('service_offerings',)
	#readonly_fields = [f.name for f in CMDBdevice._meta.get_fields()] # virker ikke

@admin.register(CMDBDisk)
class UserChangeLogAdmin(admin.ModelAdmin):
	list_display = ('name', 'mount_point', 'operational_status', 'file_system', 'size_bytes', 'free_space_bytes', 'computer_ref' )
	search_fields = ('computer',)
	list_filter = ('file_system', 'operational_status', )


@admin.register(Loggkategori)
class LoggkategoriAdmin(admin.ModelAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	search_fields = ('navn', 'definisjon')



@admin.register(Autentiseringsteknologi)
class AutentiseringsteknologiAdmin(admin.ModelAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	search_fields = ('navn', 'definisjon')

	def get_ordering(self, request):
		return ['navn']


@admin.register(Autentiseringsmetode)
class AutentiseringsmetodeAdmin(admin.ModelAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	search_fields = ('navn', 'definisjon')

	def get_ordering(self, request):
		return ['navn']


@admin.register(InformasjonsKlasse)
class InformasjonsKlasseAdmin(admin.ModelAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	search_fields = ('navn', 'beskrivelse')

	def get_ordering(self, request):
		return ['navn']


@admin.register(InformasjonsKategori)
class InformasjonsKategoriAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('kode', 'tittel', 'nivaa', 'parent', 'aktiv', 'bk_vurdering')
	search_fields = ('kode', 'kode_normalisert', 'tittel', 'her_legges', 'bk_vurdering')
	list_filter = ('nivaa', 'aktiv')
	autocomplete_fields = ('parent',)

	def get_ordering(self, request):
		return ['rekkefolge', 'kode_normalisert']

	def get_search_results(self, request, queryset, search_term):
		queryset, may_have_duplicates = super().get_search_results(request, queryset, search_term)
		# 2026-09-15: System/SystemBruk assignment pickers should only list active leaves.
		related = (request.GET.get('model_name') or '').lower()
		if related in ('system', 'systembrukinformasjonskategori'):
			queryset = queryset.filter(nivaa='underfunksjon', aktiv=True)
		return queryset, may_have_duplicates


@admin.register(ApplicationLog)
class ApplicationLogAdmin(admin.ModelAdmin):
	list_display = ('event_type', 'message', 'opprettet')
	search_fields = ('event_type', 'message')
	list_filter = ('opprettet',)


@admin.register(CMDBdatabase)
class CMDBdatabaseAdmin(admin.ModelAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('db_database', 'sub_name', 'db_version', 'db_u_datafilessizekb', 'db_used_for', 'db_operational_status', 'db_comments', )
	search_fields = ('db_database', 'sub_name__navn', 'db_comments', 'db_version')
	list_filter = ('opprettet', 'db_operational_status', 'db_version',)
	autocomplete_fields = ('db_server_modelref',)




@admin.register(Nettverksgruppe)
class NettverksgruppeAdmin(admin.ModelAdmin):
	list_display = ('name', 'members',)
	search_fields = ('name', 'members',)


@admin.register(Brannmurregel)
class BrannmurregelAdmin(admin.ModelAdmin):
	list_display = ('regel_id', 'active', 'permit', 'source', 'destination', 'protocol', 'comment',)
	search_fields = ('source', 'destination', 'protocol', 'comment',)
	list_filter = ('active', 'permit', 'brannmur',)
	autocomplete_fields = ('ref_vip', 'ref_server', 'ref_vlan',)


''' Visning av  logger i django adminpanelet
https://djangosnippets.org/snippets/3009/ '''
action_names = {
	ADDITION: 'Ny',
	CHANGE:   'Endret',
	DELETION: 'Slettet',
}

class FilterBase(admin.SimpleListFilter):
	def queryset(self, request, queryset):
		if self.value():
			dictionary = dict(((self.parameter_name, self.value()),))
			return queryset.filter(**dictionary)

class ActionFilter(FilterBase):
	title = 'action'
	parameter_name = 'action_flag'
	def lookups(self, request, model_admin):
		return action_names.items()


class UserFilter(FilterBase):
	"""Use this filter to only show current users, who appear in the log."""
	title = 'user'
	parameter_name = 'user_id'
	def lookups(self, request, model_admin):
		return tuple((u.id, u.username)
			for u in User.objects.filter(pk__in =
				LogEntry.objects.values_list('user_id').distinct())
		)


class AdminFilter(UserFilter):
	"""Use this filter to only show current Superusers."""
	title = 'admin'
	def lookups(self, request, model_admin):
		return tuple((u.id, u.username) for u in User.objects.filter(is_superuser=True))


class StaffFilter(UserFilter):
	"""Use this filter to only show current Staff members."""
	title = 'staff'
	def lookups(self, request, model_admin):
		return tuple((u.id, u.username) for u in User.objects.filter(is_staff=True))


@admin.register(LogEntry)
class LogEntryAdmin(admin.ModelAdmin):
	date_hierarchy = 'action_time'
	#readonly_fields = LogEntry._meta.get_all_field_names() virker ikke
	readonly_fields = [f.name for f in LogEntry._meta.get_fields()]

	list_filter = [
		UserFilter,
		ActionFilter,
		'content_type',
		# 'user',
	]

	search_fields = [
		'object_repr',
		'change_message'
	]


	list_display = [
		'action_time',
		'user',
		'content_type',
		'object_link',
		'action_flag',
		'action_description',
		'change_message',
	]

	def has_add_permission(self, request):
		return False

	def has_change_permission(self, request, obj=None):
		return request.user.is_superuser and request.method != 'POST'

	def has_delete_permission(self, request, obj=None):
		if request.user.is_superuser:
			return True
		return False

	def object_link(self, obj):
		ct = obj.content_type
		repr_ = escape(obj.object_repr)
		try:
			href = reverse('admin:%s_%s_change' % (ct.app_label, ct.model), args=[obj.object_id])
			link = u'<a href="%s">%s</a>' % (href, repr_)
		except NoReverseMatch:
			link = repr_
		return link if obj.action_flag != DELETION else repr_
	object_link.allow_tags = True
	object_link.admin_order_field = 'object_repr'
	object_link.short_description = u'object'

	def queryset(self, request):
		return super(LogEntryAdmin, self).queryset(request) \
			.prefetch_related('content_type')

	def action_description(self, obj):
		return action_names[obj.action_flag]
	action_description.short_description = 'Action'


@admin.register(KritiskFunksjon)
class KritiskFunksjonAdmin(admin.ModelAdmin):
	list_display = ('navn', 'kategori',)
	search_fields = ('navn',)
	#list_filter = ('')


@admin.register(KritiskKapabilitet)
class KritiskKapabilitetAdmin(admin.ModelAdmin):
	list_display = ('navn', 'funksjon', 'beskrivelse')
	search_fields = ('navn', 'beskrivelse')
	#list_filter = ('')


@admin.register(GraphLayout)
class GraphLayoutAdmin(admin.ModelAdmin):
	list_display = ('virksomhet', 'zoom', 'pan_x', 'pan_y', 'updated_at')


@admin.register(SystemGraphLayout)
class SystemGraphLayoutAdmin(admin.ModelAdmin):
	list_display = ('system', 'zoom', 'pan_x', 'pan_y', 'locked', 'updated_at')
	list_filter = ('locked',)
	search_fields = ('system__systemnavn',)


@admin.register(CVE)
class CVEAdmin(admin.ModelAdmin):
	list_display = (
		"cve_id",
		"severity",
		"cvss_score",
		"published_at",
	)
	search_fields = (
		"cve_id",
		"description",
	)
	list_filter = (
		"severity",
		"published_at",
	)
	readonly_fields = (
		"cve_id",
	)

	def has_add_permission(self, request):
		return False

	def has_change_permission(self, request, obj=None):
		return False

	def has_delete_permission(self, request, obj=None):
		return False

@admin.register(AzureDeviceVulnerability)
class AzureDeviceVulnerabilityAdmin(admin.ModelAdmin):
	list_display = (
		"device",
		"cve",
		"severity",
		"product_name",
		"product_vendor",
		"product_version",
		"first_seen",
		"last_seen",
	)
	list_filter = (
		"severity",
		"product_vendor",
		"first_seen",
		"last_seen",
	)
	search_fields = (
		"device__hostname",
		"device__device_id",
		"cve__cve_id",
		"product_name",
		"product_version",
	)
	autocomplete_fields = (
		"device",
		"cve",
	)

	def has_add_permission(self, request):
		return False

	def has_change_permission(self, request, obj=None):
		return False

	def has_delete_permission(self, request, obj=None):
		return False

@admin.register(AzureDevice)
class AzureDeviceAdmin(admin.ModelAdmin):
	list_display = (
		"device_id",
		"hostname",
		"os_platform",
		"exposure_level",
		"risk_score",
		"first_seen",
		"last_seen",
	)
	search_fields = (
		"device_id",
		"hostname",
		"aad_device_id",
	)
	list_filter = (
		"os_platform",
		"exposure_level",
		"risk_score",
		"first_seen",
		"last_seen",
	)
	readonly_fields = (
		"last_metadata_sync",
	)

	def has_add_permission(self, request):
		return False

	def has_change_permission(self, request, obj=None):
		return False

	def has_delete_permission(self, request, obj=None):
		return False


class RiskScopeMemberInline(admin.TabularInline):
	model = RiskScopeMember
	extra = 0
	fields = ('user', 'role', 'added_by')
	autocomplete_fields = ('user', 'added_by')


class RiskActionInline(admin.TabularInline):
	model = RiskAction
	extra = 0
	fields = ('beskrivelse', 'ansvarlig', 'frist', 'status', 'kilde')
	filter_horizontal = ('scenarios',)


@admin.register(RiskCriteriaConfig)
class RiskCriteriaConfigAdmin(SimpleHistoryAdmin):
	list_display = ('title', 'is_active', 'sist_oppdatert', 'oppdatert_av')
	list_filter = ('is_active',)
	search_fields = ('title',)
	readonly_fields = ('sist_oppdatert',)
	autocomplete_fields = ('oppdatert_av',)


@admin.register(RiskScope)
class RiskScopeAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('title', 'status', 'virksomhet', 'sist_revidert', 'opprettet')
	list_filter = ('status', 'sist_revidert', ('virksomhet', admin.RelatedOnlyFieldListFilter))
	list_select_related = ('virksomhet',)
	search_fields = ('title', 'beskrivelse', 'source_filename')
	autocomplete_fields = ('virksomhet',)
	filter_horizontal = ('participant_groups',)
	inlines = [RiskScopeMemberInline, RiskActionInline]


@admin.register(RiskScopeMember)
class RiskScopeMemberAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('scope', 'user', 'role', 'opprettet')
	list_filter = ('role',)
	search_fields = ('scope__title', 'user__username', 'user__first_name', 'user__last_name')
	autocomplete_fields = ('scope', 'user', 'added_by')


class RiskVirksomhetGroupMemberInline(admin.TabularInline):
	model = RiskVirksomhetGroupMember
	extra = 0
	fields = ('user', 'added_by')
	autocomplete_fields = ('user', 'added_by')


@admin.register(RiskVirksomhetGroup)
class RiskVirksomhetGroupAdmin(SimpleHistoryAdmin):
	list_display = ('title', 'virksomhet', 'virksomhet_read_only', 'opprettet', 'sist_oppdatert', 'created_by')
	list_filter = ('virksomhet', 'virksomhet_read_only')
	search_fields = ('title', 'beskrivelse', 'virksomhet__virksomhetsforkortelse')
	autocomplete_fields = ('virksomhet', 'created_by')
	inlines = [RiskVirksomhetGroupMemberInline]


@admin.register(RiskVirksomhetGroupMember)
class RiskVirksomhetGroupMemberAdmin(SimpleHistoryAdmin):
	list_display = ('group', 'user', 'opprettet')
	list_filter = ('group__virksomhet',)
	search_fields = ('group__title', 'user__username')
	autocomplete_fields = ('group', 'user', 'added_by')


@admin.register(RiskScenario)
class RiskScenarioAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('risk_id', 'scope', 'konsekvens_nivaa', 'sannsynlighet_nivaa', 'konsekvens_etter', 'sannsynlighet_etter')
	list_filter = ('scope',)
	search_fields = ('risk_id', 'uonsket_hendelse')
	autocomplete_fields = ('scope', 'systemer')


@admin.register(RiskAction)
class RiskActionAdmin(SimpleHistoryAdmin):
	actions = [export_as_csv_action("CSV Eksport")]
	list_display = ('beskrivelse', 'scope', 'status', 'eskaleres', 'frist', 'ansvarlig')
	list_filter = ('status', 'kilde', 'scope')
	search_fields = ('beskrivelse', 'ansvarlig')
	autocomplete_fields = ('scope',)
	filter_horizontal = ('scenarios',)


@admin.register(RiskFramework)
class RiskFrameworkAdmin(SimpleHistoryAdmin):
	list_display = ('title', 'slug', 'is_active', 'sist_oppdatert')
	list_filter = ('is_active',)
	search_fields = ('title', 'slug', 'beskrivelse')

	def has_module_permission(self, request):
		return request.user.is_superuser

	def has_view_permission(self, request, obj=None):
		return request.user.is_superuser

	def has_add_permission(self, request):
		return request.user.is_superuser

	def has_change_permission(self, request, obj=None):
		return request.user.is_superuser

	def has_delete_permission(self, request, obj=None):
		return request.user.is_superuser


@admin.register(RiskFrameworkNode)
class RiskFrameworkNodeAdmin(SimpleHistoryAdmin):
	list_display = ('display_code', 'title', 'framework', 'parent', 'status', 'nummer')
	list_filter = ('framework', 'status', 'parent')
	search_fields = ('title', 'forklaring')
	autocomplete_fields = ('framework', 'parent')

	def has_module_permission(self, request):
		return request.user.is_superuser

	def has_view_permission(self, request, obj=None):
		return request.user.is_superuser

	def has_add_permission(self, request):
		return request.user.is_superuser

	def has_change_permission(self, request, obj=None):
		return request.user.is_superuser

	def has_delete_permission(self, request, obj=None):
		return request.user.is_superuser


@admin.register(RiskSammenstilling)
class RiskSammenstillingAdmin(SimpleHistoryAdmin):
	list_display = ('title', 'framework', 'owner_group', 'is_active', 'sist_oppdatert')
	list_filter = ('is_active', 'framework')
	search_fields = ('title', 'beskrivelse')
	autocomplete_fields = ('framework', 'owner_group', 'created_by')
	filter_horizontal = ('reader_groups',)


@admin.register(RiskSammenstillingScenarioLink)
class RiskSammenstillingScenarioLinkAdmin(SimpleHistoryAdmin):
	list_display = ('sammenstilling', 'scenario', 'framework_node', 'mapped_by', 'mapped_at')
	list_filter = ('sammenstilling__framework',)
	search_fields = ('scenario__uonsket_hendelse', 'framework_node__title')
	autocomplete_fields = ('sammenstilling', 'scenario', 'framework_node', 'mapped_by')


@admin.register(RiskSammenstillingNodeAssessment)
class RiskSammenstillingNodeAssessmentAdmin(SimpleHistoryAdmin):
	list_display = ('sammenstilling', 'framework_node', 'konsekvens_nivaa', 'sannsynlighet_nivaa', 'sist_revidert')
	list_filter = ('sammenstilling__framework',)
	search_fields = ('framework_node__title', 'begrunnelse')
	autocomplete_fields = ('sammenstilling', 'framework_node', 'revidert_av')


# django-mailer: utvidet søk på To/Cc/Bcc i MessageLog
from systemoversikt import mailer_admin  # noqa: E402, F401