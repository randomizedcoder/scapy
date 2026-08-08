# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information

# scapy.contrib.description = UDP-Lite (RFC 3828)
# scapy.contrib.status = loads

"""
UDP-Lite (Lightweight User Datagram Protocol)

RFC 3828: https://datatracker.ietf.org/doc/html/rfc3828

UDP-Lite is a transport protocol, IP protocol number 136. Its header is the
same width as UDP, except that the second 16-bit word carries a *checksum
coverage* value instead of a length: it indicates how many octets, counted
from the first octet of the UDP-Lite header, are protected by the checksum.
A coverage of 0 means the whole datagram is covered; the minimum legal
non-zero coverage is 8 (the header only). The datagram length itself is taken
from the IP layer.
"""

import struct

from scapy.packet import Packet, bind_layers
from scapy.fields import ShortEnumField, ShortField, XShortField
from scapy.layers.inet import IP, UDP_SERVICES, in4_chksum
from scapy.layers.inet6 import IPv6, in6_chksum
from scapy.error import log_runtime

IPPROTO_UDPLITE = 136


class UDPLite(Packet):
    name = "UDPLite"
    fields_desc = [ShortEnumField("sport", 0, UDP_SERVICES),
                   ShortEnumField("dport", 0, UDP_SERVICES),
                   ShortField("cov", None),
                   XShortField("chksum", None)]

    def post_build(self, p, pay):
        p += pay
        cov = self.cov
        if cov is None:
            # Default to covering the whole datagram (encoded as 0, RFC 3828).
            cov = 0
            p = p[:4] + struct.pack("!H", cov) + p[6:]
        if self.chksum is None:
            # Coverage 0 means "cover everything"; else cover `cov` octets.
            covered = p if cov == 0 else p[:cov]
            if isinstance(self.underlayer, IP):
                ck = in4_chksum(IPPROTO_UDPLITE, self.underlayer, covered)
            elif isinstance(self.underlayer, IPv6):
                ck = in6_chksum(IPPROTO_UDPLITE, self.underlayer, covered)
            else:
                log_runtime.info(
                    "No IP underlayer to compute UDP-Lite checksum. "
                    "Leaving null."
                )
                return p
            # Per RFC 768: a computed checksum of 0 is sent as 0xFFFF.
            if ck == 0:
                ck = 0xFFFF
            p = p[:6] + struct.pack("!H", ck) + p[8:]
        return p

    def mysummary(self):
        if isinstance(self.underlayer, IP):
            return self.underlayer.sprintf(
                "UDPLite %IP.src%:%UDPLite.sport% > "
                "%IP.dst%:%UDPLite.dport%")
        elif isinstance(self.underlayer, IPv6):
            return self.underlayer.sprintf(
                "UDPLite %IPv6.src%:%UDPLite.sport% > "
                "%IPv6.dst%:%UDPLite.dport%")
        return self.sprintf("UDPLite %UDPLite.sport% > %UDPLite.dport%")


bind_layers(IP, UDPLite, proto=IPPROTO_UDPLITE)
bind_layers(IPv6, UDPLite, nh=IPPROTO_UDPLITE)
