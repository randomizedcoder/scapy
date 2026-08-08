# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information

# scapy.contrib.description = TRILL (RFC 6325)
# scapy.contrib.status = loads

"""
TRILL: Transparent Interconnection of Lots of Links

RFC 6325: https://datatracker.ietf.org/doc/html/rfc6325

A TRILL data frame carries an encapsulated (inner) Ethernet frame between
RBridges, identified on the wire by EtherType 0x22F3. The 6-byte TRILL
header is optionally followed by ``op_len`` 32-bit words of options and then
the inner Ethernet frame.
"""

from scapy.packet import Packet, bind_layers
from scapy.fields import BitField, ShortField, StrLenField
from scapy.layers.l2 import Ether


class TRILL(Packet):
    name = "TRILL"
    fields_desc = [
        BitField("version", 0, 2),
        BitField("reserved", 0, 2),
        BitField("multi_dst", 0, 1),      # M: multi-destination flag
        BitField("op_len", 0, 5),         # options length, in 32-bit words
        BitField("hop_count", 0, 6),
        ShortField("egress_nick", 0),     # egress RBridge nickname
        ShortField("ingress_nick", 0),    # ingress RBridge nickname
        StrLenField("options", b"",
                    length_from=lambda pkt: pkt.op_len * 4),
    ]

    def mysummary(self):
        return self.sprintf(
            "TRILL (ingress=%TRILL.ingress_nick% "
            "egress=%TRILL.egress_nick% hops=%TRILL.hop_count%)")


bind_layers(Ether, TRILL, type=0x22F3)
bind_layers(TRILL, Ether)               # inner Ethernet frame follows
