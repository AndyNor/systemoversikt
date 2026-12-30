# -*- coding: utf-8 -*-
# Change log:
# 2026-12-30: Escape CMDB values in Shodan lookup HTML – DNS names and comments were interpolated raw.
# 2026-12-30: Shared CMDB/VIP IP lookup used by /api/vulnapp/ipsok/ and Shodan pages.
import ipaddress

from django.core.exceptions import ObjectDoesNotExist
from django.utils import timezone
from django.utils.html import escape

from systemoversikt.models import DNSrecord, NetworkIPAddress


def lookup_ip_cmdb(ip_string, port_string="", mark_exposed=True):
	"""
	Look up an IP in CMDB. Returns the same dict shape as the vulnapp ipsok API.
	When mark_exposed is True, matching servers get eksternt_eksponert_dato = now.
	"""
	ip_string = (ip_string or "").strip()
	port_string = (port_string or "").strip()
	if ip_string == "":
		return {"error": "Ingen IP-adresse oppgitt. Send som GET-variabel 'ip'"}
	try:
		ipaddress.ip_address(ip_string)
	except ValueError:
		return {"error": "Ikke en gyldig IP-adresse"}

	if DNSrecord.objects.filter(ip_address=ip_string).count() <= 15:
		dns_match = [inst.dns_name for inst in DNSrecord.objects.filter(ip_address=ip_string).all()]
	else:
		dns_match = ["Flere enn 15"]

	try:
		ip_match = NetworkIPAddress.objects.get(ip_address=ip_string)

		vlan_match = ["%s subnet /%s: %s" % (inst.ip_address, inst.subnet_mask, inst.comment) for inst in ip_match.vlan.all()]
		vip_match = ["%s port %s" % (vip.vip_name, vip.port) for vip in ip_match.viper.all()]
		members = []

		if mark_exposed:
			for server in ip_match.servere.all():
				server.eksternt_eksponert_dato = timezone.now()
				server.save()

		for vip in ip_match.viper.all():
			if port_string != "":
				try:
					if vip.port != int(port_string):
						continue
				except (TypeError, ValueError):
					continue
			for pool in vip.nested_pool_members():
				host_vlan = ""
				for local_ip in pool.server.network_ip_address.all():
					domaint_vlan = local_ip.dominant_vlan()
					if domaint_vlan:
						host_vlan = "%s (%s/%s)" % (domaint_vlan.comment, domaint_vlan.ip_address, domaint_vlan.subnet_mask)

				if mark_exposed:
					pool.server.eksternt_eksponert_dato = timezone.now()
					pool.server.save()

				members.append({
					"server": pool.server.comp_name,
					"host_ip": pool.ip_address,
					"external_vip": "%s port %s" % (vip.vip_name, vip.port),
					"server_vlan": host_vlan,
					"bss": [offering.navn for offering in pool.server.service_offerings.all()],
				})
		vip_pool_members = members

	except ObjectDoesNotExist:
		return {"error": "Ingen treff på IP-adresse"}

	return {
		"query_ip": ip_string,
		"query_port": port_string,
		"dns_matches": dns_match,
		"vip_matches": vip_match,
		"vip_pool_members": vip_pool_members,
		"matching_vlans": vlan_match,
	}


def format_iplookup_html(result):
	if not result:
		return "-"
	if "error" in result:
		return "Ingen treff"
	dns = "".join(["<li>%s</li>" % escape(item) for item in result.get("dns_matches") or []])
	vip = "".join(["<li>%s</li>" % escape(item) for item in result.get("vip_matches") or []])
	vlans = result.get("matching_vlans") or []
	vlan = "".join(["<li>%s</li>" % escape(item) for item in vlans[:-1]])
	pool_members = "".join([
		"<li>%s %s %s</li>" % (
			escape(item.get("server") or ""),
			escape(item.get("host_ip") or ""),
			escape(item.get("external_vip") or ""),
		)
		for item in (result.get("vip_pool_members") or [])
	])
	return "DNS: %s<br>VIP: %s<br>VLAN: %s<br>Pool members: %s" % (dns, vip, vlan, pool_members)
