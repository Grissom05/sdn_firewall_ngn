from dataclasses import dataclass
import ipaddress
import time
from typing import Dict, Optional


TCP_IDLE_TIMEOUT = 300
TCP_PENDING_TIMEOUT = 30
UDP_IDLE_TIMEOUT = 60
STATE_CLEANUP_INTERVAL = 60

TCP_SYN = 0x02
TCP_RST = 0x04
TCP_ACK = 0x10
TCP_FIN = 0x01


@dataclass(frozen=True)
class FlowKey:
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int

    def reverse(self):
        return FlowKey(
            self.protocol,
            self.dst_ip,
            self.dst_port,
            self.src_ip,
            self.src_port,
        )


@dataclass
class Connection:
    state: str
    last_seen: float
    idle_timeout: int
    client_seq: Optional[int] = None
    server_seq: Optional[int] = None


class StatefulFirewall:
    """Tiene lo stato delle connessioni TCP e UDP autorizzate."""

    def __init__(self):
        self.connections: Dict[FlowKey, Connection] = {}
        self.last_cleanup = 0

    def process_packet(
        self, flow: FlowKey, tcp_flags=0, tcp_seq=0, tcp_ack=0,
        allow_new=False, now=None
    ) -> Optional[int]:
        """Restituisce il timeout del flusso ammesso oppure None se va scartato."""
        now = time.monotonic() if now is None else now
        self._cleanup(now)

        connection = self.connections.get(flow)
        reverse = False
        if connection is None:
            connection = self.connections.get(flow.reverse())
            reverse = connection is not None

        if connection is not None:
            if now - connection.last_seen >= connection.idle_timeout:
                self.connections.pop(flow, None)
                self.connections.pop(flow.reverse(), None)
                connection = None

        if connection is not None:
            if flow.protocol == "tcp":
                if tcp_flags & TCP_RST:
                    self._remove_connection(flow)
                    return TCP_IDLE_TIMEOUT

                if connection.state == "SYN_SENT":
                    if reverse:
                        if connection.client_seq is None:
                            return None
                        expected_ack = (connection.client_seq + 1) & 0xFFFFFFFF
                        if (
                            (tcp_flags & (TCP_SYN | TCP_ACK)) != (TCP_SYN | TCP_ACK)
                            or tcp_ack != expected_ack
                        ):
                            return None
                        connection.state = "SYN_RECEIVED"
                        connection.server_seq = tcp_seq
                        connection.last_seen = now
                        return TCP_PENDING_TIMEOUT
                    if (
                        (tcp_flags & TCP_SYN) and not (tcp_flags & TCP_ACK)
                        and tcp_seq == connection.client_seq
                    ):
                        connection.last_seen = now
                        return connection.idle_timeout
                    return None

                if connection.state == "SYN_RECEIVED":
                    if connection.client_seq is None or connection.server_seq is None:
                        return None
                    expected_client_ack = (connection.client_seq + 1) & 0xFFFFFFFF
                    expected_server_ack = (connection.server_seq + 1) & 0xFFFFFFFF
                    if reverse:
                        if (
                            (tcp_flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
                            and tcp_seq == connection.server_seq
                            and tcp_ack == expected_client_ack
                        ):
                            connection.last_seen = now
                            return connection.idle_timeout
                        return None

                    if (
                        (tcp_flags & TCP_ACK)
                        and not (tcp_flags & TCP_SYN)
                        and tcp_seq == expected_client_ack
                        and tcp_ack == expected_server_ack
                    ):
                        connection.state = "ESTABLISHED"
                        connection.idle_timeout = TCP_IDLE_TIMEOUT
                    elif (tcp_flags & TCP_SYN) and not (tcp_flags & TCP_ACK):
                        connection.last_seen = now
                        return connection.idle_timeout
                    else:
                        return None

                connection.last_seen = now

                return TCP_IDLE_TIMEOUT

            connection.last_seen = now
            return UDP_IDLE_TIMEOUT

        if not allow_new:
            return None

        if flow.protocol == "tcp":
            if (
                not (tcp_flags & TCP_SYN)
                or (tcp_flags & (TCP_ACK | TCP_RST | TCP_FIN))
            ):
                return None
            self.connections[flow] = Connection(
                "SYN_SENT", now, TCP_PENDING_TIMEOUT, client_seq=tcp_seq
            )
            return TCP_PENDING_TIMEOUT

        if flow.protocol == "udp":
            self.connections[flow] = Connection("ESTABLISHED", now, UDP_IDLE_TIMEOUT)
            return UDP_IDLE_TIMEOUT

        return None

    def _remove_connection(self, flow):
        self.connections.pop(flow, None)
        self.connections.pop(flow.reverse(), None)

    def _cleanup(self, now):
        if now - self.last_cleanup < STATE_CLEANUP_INTERVAL:
            return

        expired = [
            flow for flow, connection in self.connections.items()
            if now - connection.last_seen >= connection.idle_timeout
        ]
        for flow in expired:
            self.connections.pop(flow, None)
        self.last_cleanup = now


def rule_matches_flow(rule: dict, flow: FlowKey) -> bool:
    """Verifica i campi IP, protocollo e porta di una regola ALLOW."""
    for field, address in (("ip_src", flow.src_ip), ("ip_dst", flow.dst_ip)):
        network = rule[field]
        if network != "any" and ipaddress.ip_address(address) not in ipaddress.ip_network(
            network, strict=False
        ):
            return False

    if rule["protocol"] != "any" and rule["protocol"] != flow.protocol:
        return False

    if rule["port"] is not None and rule["protocol"] in ("tcp", "udp"):
        if rule["port"] != flow.dst_port:
            return False

    return True
