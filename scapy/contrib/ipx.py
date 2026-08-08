# SPDX-License-Identifier: GPL-2.0-only
# This file is part of Scapy
# See https://scapy.net/ for more information

# scapy.contrib.description = Internetwork Packet Exchange (IPX)
# scapy.contrib.status = loads

"""
IPX: Novell Internetwork Packet Exchange

A Xerox-IDP-derived network-layer protocol. Over Ethernet II it uses
EtherType 0x8137. The 30-byte header carries 4-byte network numbers and
6-byte node numbers (the station MAC), and demultiplexes upper protocols
(RIP, SAP, SPX, NCP, ...) by socket number.
"""

import struct

from scapy.packet import Packet, bind_layers
from scapy.fields import (
    ByteEnumField,
    ByteField,
    MACField,
    ShortField,
    XIntField,
    XShortEnumField,
    XShortField,
)
from scapy.layers.l2 import Ether

IPX_SOCKETS = {
    0x0451: "NCP",
    0x0452: "SAP",
    0x0453: "RIP",
    0x0455: "NetBIOS",
    0x0456: "Diagnostic",
    0x0457: "Serialization",
    0x9001: "NLSP",
    0x9004: "IPXWAN",
}

IPX_PACKET_TYPES = {
    0: "Unknown",
    1: "RIP",
    4: "SAP",
    5: "SPX",
    17: "NCP",
    20: "NetBIOS/Propagated",
}


class IPX(Packet):
    name = "IPX"
    fields_desc = [
        XShortField("chksum", 0xFFFF),
        ShortField("length", None),
        ByteField("tc", 0),
        ByteEnumField("ptype", 0, IPX_PACKET_TYPES),
        XIntField("dst_net", 0),
        MACField("dst_node", "00:00:00:00:00:00"),
        XShortEnumField("dst_socket", 0, IPX_SOCKETS),
        XIntField("src_net", 0),
        MACField("src_node", "00:00:00:00:00:00"),
        XShortEnumField("src_socket", 0, IPX_SOCKETS),
    ]

    def post_build(self, p, pay):
        p += pay
        if self.length is None:
            tmp_len = len(p)
            p = p[:2] + struct.pack("!H", tmp_len) + p[4:]
        return p

    def extract_padding(self, s):
        # `length` counts the whole IPX datagram (header + data = 30 + payload).
        if self.length is not None and self.length >= 30:
            plen = self.length - 30
            return s[:plen], s[plen:]
        return s, b""

    def mysummary(self):
        return self.sprintf(
            "IPX %IPX.src_net%.%IPX.src_node%:%IPX.src_socket% > "
            "%IPX.dst_net%.%IPX.dst_node%:%IPX.dst_socket%")


bind_layers(Ether, IPX, type=0x8137)
