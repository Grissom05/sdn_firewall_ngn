"""
Cosa fa:
  - risponde agli ARP per gli IP dei gateway (ARP proxy)
  - impara IP -> (MAC, porta) dai pacchetti che vede
  - instrada i pacchetti tra le zone installando regole sullo switch

Priorita' delle regole sullo switch:
    0 = tutto cio' che non conosce -> controller
   
    
  100 = blocchi del firewall
"""

import ipaddress
import firewall_rules
import json
import time
from ryu.lib import hub
from ryu.lib.packet import tcp, udp, icmp

from ryu.base import app_manager  # framework del controller
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, ether_types
import dos
import port_scan # importo il file che ho creato per riconoscere i port scan
import arp_spoof # importo il file che ho creato per riconoscere ARP/MAC spoofing
from stateful_firewall import FlowKey, StatefulFirewall, TCP_ACK, TCP_SYN, rule_matches_flow

GW_MAC = "02:00:00:00:00:01"  # MAC virtuale del gateway, uguale per tutte le zone
TCP_FIN = 0x01  # bit FIN dei flag TCP (serve per riconoscere FIN/XMAS scan)


# porta OpenFlow -> (rete della zona, IP del gateway)
ZONES = {
    1: (ipaddress.ip_network("10.0.1.0/24"), "10.0.1.1"),       # indirizzo gateway LAN1
    2: (ipaddress.ip_network("10.0.2.0/24"), "10.0.2.1"),       # indirizzo gateway LAN2
    3: (ipaddress.ip_network("10.0.3.0/24"), "10.0.3.1"),       # indirizzo gateway LAN3 (server)
    4: (ipaddress.ip_network("203.0.113.0/24"), "203.0.113.1")  # indirizzo gateway EXT
}

GW_IPS = {gw for _, gw in ZONES.values()}  # crea un set con tutti gli IP dei gateway, per rispondere agli ARP


# Priorità delle regole


PRIO_MISS = 0# regola di default: manda al controller tutto ciò che non conosce
PRIO_ROUTE = 60   # inoltro tra zone
PRIO_FIREWALL = 100


class L3Firewall(app_manager.RyuApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]  # versione di OpenFlow da usare

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.dos = dos.DosDetector()
        self.port_scan = port_scan.PortScanDetector() # accendo il controllore del port scan (come quello del DoS)
        self.arp_spoof = arp_spoof.ArpSpoofDetector(gw_ips=GW_IPS, gw_mac=GW_MAC) # accendo il controllore ARP/MAC spoofing
        self.flow_counts = {}   # chiave flusso -> ultimo packet_count
        self.ip_total = {}      # IP sorgente -> pacchetti cumulativi
        self.reply_buf = []     # statistiche arrivate a pezzi
        self.last_sample = None
        self.monitor_thread = None
        self.blocked = {}  # IP -> quando scade il blocco
        self.block_reasons = {}  # IP -> motivo del blocco (DoS / Port scan)
        self.stateful = StatefulFirewall()
        self.rules = []
        self.allow_rules = []

        self.hosts = {}  # IP -> (MAC, porta): memoria degli host conosciuti dal controller
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def on_switch_connected(self, ev):  #ev sarebbe l'evento

        dp = ev.msg.datapath  # dp rappresenta lo switch
        ofp, parser = dp.ofproto, dp.ofproto_parser  #ofp rappresenta le costanti di Openflow, parser invece serve per costruire i pacchetti OpenFlow da inviare allo switch

        # Elimina le vecchie regole presenti sullo switch
        self.clear_flows(dp)

        # table-miss: i pacchetti senza una regola corrispondente vanno al controller
        match = parser.OFPMatch()  #OFPMatch()  serve per definire le condizini che un pacchetto deve soddisfare affinchè venga applicata una regola dello switch

        actions = [   #azioni che deve fare lo switch quando riceve un pacchetto che corrisponde al match
            parser.OFPActionOutput(
                ofp.OFPP_CONTROLLER,  #mandato al controller Ryu
                ofp.OFPCML_NO_BUFFER  #manda tutti i dati
            )
        ]

        self.add_flow(dp, PRIO_MISS, match, actions) #installazione della regola nello switch

        # Carica le regole statiche del firewall dal file JSON
        self.install_static_rules(dp)

        now = time.time()
        for ip, expires in list(self.blocked.items()):
            remaining = int(expires - now)
            if remaining > 0:
                self.block_source(dp, ip, remaining,
                                  reason=self.block_reasons.get(ip, "DoS"))
            else:
                del self.blocked[ip]
                self.block_reasons.pop(ip, None)

        self.logger.info("Switch %s connesso", dp.id)

        # Avvia il monitor delle statistiche (il vecchio thread, se esiste, va fermato)
        if self.monitor_thread is not None:
            self.monitor_thread.kill()
        self.monitor_thread = hub.spawn(self._monitor, dp)


    def clear_flows(self, dp):
        """Cancella tutte le regole presenti nello switch."""

        ofp, parser = dp.ofproto, dp.ofproto_parser

        dp.send_msg(parser.OFPFlowMod(
            datapath=dp,
            command=ofp.OFPFC_DELETE,
            out_port=ofp.OFPP_ANY,
            out_group=ofp.OFPG_ANY,
            match=parser.OFPMatch()
        ))


    def add_flow(self, dp, priority, match, actions, idle_timeout=0):  #idle timeout = 0 significa che la regola non scade mai, se idle_timeout > 0 allora la regola scade dopo idle_timeout secondi di inattività

        ofp, parser = dp.ofproto, dp.ofproto_parser

        # Crea le istruzioni da eseguire quando un pacchetto corrisponde alla regola
        instructions = [
            parser.OFPInstructionActions( 
                ofp.OFPIT_APPLY_ACTIONS,   #applica le azioni specificate al pacchetto
                actions
            )
        ]

        dp.send_msg(parser.OFPFlowMod(
            datapath=dp,
            priority=priority,
            match=match,
            instructions=instructions,
            idle_timeout=idle_timeout
        ))

    def zone_of(self, ip):

        addr = ipaddress.ip_address(ip)

        for port, (net, _) in ZONES.items():

            if addr in net:  # verifica a quale sottorete appartiene l'indirizzo IP
                return port

        return None


    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def on_packet_in(self, ev):  # pacchetti che arrivano al controller

        msg = ev.msg
        dp = msg.datapath
        in_port = msg.match['in_port']  # porta dello switch da cui è entrato il pacchetto

        pkt = packet.Packet(msg.data)  # msg.data contiene i byte del pacchetto

        eth = pkt.get_protocol(ethernet.ethernet)  # estrae il livello Ethernet
        arp_pkt = pkt.get_protocol(arp.arp)
        ip_pkt = pkt.get_protocol(ipv4.ipv4)

        # Controlla se il pacchetto è ARP oppure IPv4 e richiama la funzione corretta

        #per fare il dDos mi serve anche il protocollo di livello 4 che può essere tcp o udp o icmp
        l4_pkt = (pkt.get_protocol(tcp.tcp) or pkt.get_protocol(udp.udp) or pkt.get_protocol(icmp.icmp))

        if arp_pkt:
            self.handle_arp(dp, in_port, eth, arp_pkt)

        elif ip_pkt:
            self.handle_ip(dp, msg, in_port, eth, ip_pkt, l4_pkt)

    def handle_arp(self, dp, in_port, eth, a):

        # controllo se il pacchetto ARP è sospetto: se è spoofing loggo e scarto
        # (non uso block_source, altrimenti un attaccante potrebbe far bloccare la vittima)
        zone_ok = self.zone_of(a.src_ip) == in_port
        motivo = self.arp_spoof.check(
            a.src_ip, a.src_mac, in_port, zone_ok=zone_ok, eth_src=eth.src
        )
        if motivo:
            self.logger.warning(
                "ARP spoofing rilevato sulla porta %s (%s -> %s): %s",
                in_port, a.src_ip, a.src_mac, motivo
            )
            return

        if a.src_ip != "0.0.0.0":
            self.hosts[a.src_ip] = (a.src_mac, in_port)  # impara chi ha mandato la richiesta ARP

        # Se la richiesta riguarda uno degli IP dei gateway, risponde il controller
        if a.opcode == arp.ARP_REQUEST and a.dst_ip in GW_IPS:

            # ARP proxy: il gateway risponde con il suo MAC virtuale
            self.send_arp(
                dp, in_port, arp.ARP_REPLY,
                GW_MAC, a.dst_ip,
                a.src_mac, a.src_ip, a.src_mac
            )


    def send_arp(self, dp, out_port, opcode, src_mac, src_ip,
                 dst_mac, dst_ip, eth_dst):

        ofp, parser = dp.ofproto, dp.ofproto_parser

        p = packet.Packet()

        p.add_protocol(ethernet.ethernet(
            ethertype=ether_types.ETH_TYPE_ARP,
            dst=eth_dst,
            src=src_mac
        ))

        p.add_protocol(arp.arp(
            opcode=opcode,
            src_mac=src_mac,
            src_ip=src_ip,
            dst_mac=dst_mac,
            dst_ip=dst_ip
        ))

        p.serialize()  # trasforma il pacchetto in byte e lo prepara per l'invio

        dp.send_msg(parser.OFPPacketOut(
            datapath=dp,
            buffer_id=ofp.OFP_NO_BUFFER,
            in_port=ofp.OFPP_CONTROLLER,  # il pacchetto nasce dal controller
            actions=[parser.OFPActionOutput(out_port)],
            data=p.data
        ))

    def handle_ip(self, dp, msg, in_port, eth, ip, l4_pkt):

        ofp, parser = dp.ofproto, dp.ofproto_parser

        source_zone = self.zone_of(ip.src)
        if source_zone != in_port:
            self.logger.warning(
                "Pacchetto scartato: IP sorgente %s non appartiene alla zona della porta %s",
                ip.src, in_port
            )
            return

        # source_zone == in_port è già stato verificato qui sopra, quindi zone_ok=True
        motivo = self.arp_spoof.check(ip.src, eth.src, in_port, zone_ok=True)
        if motivo:
            self.logger.warning(
                "MAC/IP spoofing rilevato sulla porta %s (%s -> %s): %s",
                in_port, ip.src, eth.src, motivo
            )
            return

        self.hosts[ip.src] = (eth.src, in_port)  # impara il mittente

        if eth.dst != GW_MAC:
            return  # non è destinato al gateway: non va instradato

        # Costruisco subito il flusso e controllo il port scan PRIMA di cercare
        # la destinazione: altrimenti i probe verso host sconosciuti o
        # inesistenti uscirebbero dalla porta ARP senza essere mai contati.
        match = self.flow_match(parser, ip, l4_pkt)
        flow = None
        tcp_flags = 0
        tcp_seq = 0
        tcp_ack = 0
        if isinstance(l4_pkt, tcp.tcp):
            flow = FlowKey("tcp", ip.src, l4_pkt.src_port, ip.dst, l4_pkt.dst_port)
            tcp_flags = l4_pkt.bits
            tcp_seq = l4_pkt.seq
            tcp_ack = l4_pkt.ack
        elif isinstance(l4_pkt, udp.udp):
            flow = FlowKey("udp", ip.src, l4_pkt.src_port, ip.dst, l4_pkt.dst_port)


        if flow is not None:
            # se questo utente è già bloccato, scarto subito il pacchetto senza fare altri controlli
            # (serve se arrivano pacchetti già in viaggio mentre il blocco è appena partito)
            if self.blocked.get(flow.src_ip, 0) > time.time():
                return

            # controllo il port scan solo per chi arriva da fuori (porta 4 = zona EXT)
            if source_zone == 4:
                is_scan_probe = False # parto supponendo che NON sia un tentativo sospetto
                if flow.protocol == "tcp":
                    # per TCP guardo i tentativi di sondaggio senza ACK:
                    # SYN (scan normale), FIN (FIN/XMAS scan) o nessun flag (NULL scan).
                    # Le risposte normali hanno ACK, quindi non fanno falsi allarmi.
                    is_scan_probe = bool(
                        not (tcp_flags & TCP_ACK)
                        and ((tcp_flags & (TCP_SYN | TCP_FIN)) or tcp_flags == 0)
                    )
                elif flow.protocol == "udp":
                    # per UDP controllo se questo pacchetto è solo la risposta a una richiesta
                    # partita prima dalla nostra LAN: se non c'è (o è scaduta), allora è un nuovo tentativo
                    rev = self.stateful.connections.get(flow.reverse())
                    is_scan_probe = (
                        rev is None or time.monotonic() - rev.last_seen >= rev.idle_timeout
                    )

                # se è davvero un nuovo tentativo, lo mando al rilevatore in port_scan.py
                # se risponde True vuol dire che ha superato le 20 porte in 10 secondi: lo blocco per 30 s
                if is_scan_probe and self.port_scan.update(
                    flow.src_ip, flow.dst_port, protocol=flow.protocol
                ):
                    self.block_source(
                        dp, flow.src_ip, port_scan.BLOCK_SECONDS, reason="Port scan"
                    )
                    return


        out_port = self.zone_of(ip.dst)  # individua la porta della rete di destinazione

        if out_port is None or out_port == in_port:
            return  # destinazione fuori dalle zone note oppure nella stessa zona

        entry = self.hosts.get(ip.dst)  # cerca nel dizionario hosts il MAC del destinatario

        if entry is None:

            # MAC ignoto: lo chiedo con un ARP. Il pacchetto corrente si perde,
            # il prossimo (ritrasmissione) passerà.
            self.send_arp(
                dp, out_port, arp.ARP_REQUEST,
                GW_MAC, ZONES[out_port][1],
                "00:00:00:00:00:00", ip.dst,
                "ff:ff:ff:ff:ff:ff"
            )

            return

        dst_mac = entry[0]

        if flow is not None:
            if any(
                rule["action"] == "drop" and rule_matches_flow(rule, flow)
                for rule in self.rules
            ):
                return

            allow_new = source_zone in (1, 2, 3) or any(
                rule_matches_flow(rule, flow)
                for rule in self.allow_rules
            )
            idle_timeout = self.stateful.process_packet(
                flow, tcp_flags=tcp_flags, tcp_seq=tcp_seq, tcp_ack=tcp_ack,
                allow_new=allow_new
            )
            if idle_timeout is None:
                self.logger.debug(
                    "Flusso TCP/UDP non autorizzato: %s:%s -> %s:%s",
                    flow.src_ip, flow.src_port, flow.dst_ip, flow.dst_port
                )
                return

        # Azioni da eseguire per inoltrare il pacchetto
        actions = [
            parser.OFPActionDecNwTtl(),
            parser.OFPActionSetField(eth_src=GW_MAC),  # indirizzo MAC del gateway
            parser.OFPActionSetField(eth_dst=dst_mac),
            parser.OFPActionOutput(out_port)  # esce dalla porta della zona di destinazione
        ]

        # Crea una regola che riconosce i pacchetti diretti a questo IP


        if flow is None:
            # ICMP e gli altri protocolli mantengono il comportamento precedente.
            self.add_flow(dp, PRIO_ROUTE, match, actions, idle_timeout=60)
        else:
            # TCP/UDP passano dal controller per aggiornare lo stato a ogni pacchetto.
            controller_actions = [
                parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)
            ]
            self.add_flow(
                dp, PRIO_ROUTE, match, controller_actions,
                idle_timeout=idle_timeout
            )

        self.logger.debug("Route installata: verso %s -> porta %s", ip.dst, out_port)

        # Inoltra anche il pacchetto che ha generato il PacketIn
        dp.send_msg(parser.OFPPacketOut(
            datapath=dp,
            buffer_id=ofp.OFP_NO_BUFFER,
            in_port=in_port,
            actions=actions,
            data=msg.data
        ))


    @set_ev_cls(ofp_event.EventOFPFlowRemoved, MAIN_DISPATCHER)
    def on_flow_removed(self, ev):
        msg = ev.msg


        # Una regola in scadenza segna la fine di un blocco solo se e' a
        # priorita' firewall e il blocco risulta davvero scaduto: cosi' una
        # regola statica che scade prima non sblocca nessuno in anticipo e
        # non cancella lo storico del port scan.
        if (msg.reason == ofproto_v1_3.OFPRR_HARD_TIMEOUT
                and msg.priority == PRIO_FIREWALL):

            ip = msg.match.get("ipv4_src")

            # Se nel frattempo e' partito un blocco piu' lungo, questa
            # scadenza vecchia non deve annullarlo.
            if ip in self.blocked and self.blocked[ip] <= time.time() + 1:
                reason = self.block_reasons.pop(ip, None)
                del self.blocked[ip]
                if reason == "Port scan":
                    self.port_scan.forget(ip)
                self.logger.info("Blocco scaduto per %s (%s)", ip, reason)

    def install_static_rules(self, dp):

        parser = dp.ofproto_parser
        ofp = dp.ofproto

        try:
            rules = firewall_rules.load_rules(firewall_rules.RULES_FILE)
        except firewall_rules.RuleError as e:
            self.rules = []
            self.allow_rules = []
            self.logger.error("Errore nel caricamento delle regole: %s", e)
            return

        self.rules = rules
        self.allow_rules = []
        drop_count = 0
        allow_count = 0
        skipped_count = 0

        for rule in rules:
            rule_id = rule.get("id", "?")
            rule_name = rule.get("name_rule", "senza nome")

            # Traduzione della regola in campi di match.
            # Se fallisce, si salta solo questa regola e si va avanti con le altre.
            try:
                match = parser.OFPMatch(**firewall_rules.rule_to_match_fields(rule))
            except (ValueError, KeyError, TypeError) as e:
                skipped_count += 1
                self.logger.error("Regola %s (%s) NON installata: %s",
                                  rule_id, rule_name, e)
                continue

            action = rule.get("action")

            if action == "drop":
                # Nessuna istruzione: lo switch scarta il pacchetto
                dp.send_msg(parser.OFPFlowMod(
                    datapath=dp,
                    priority=PRIO_FIREWALL,
                    match=match,
                    instructions=[],
                    hard_timeout=firewall_rules.rule_timeout(rule),
                    flags=ofp.OFPFF_SEND_FLOW_REM,
                ))
                drop_count += 1
                self.logger.info("Regola DROP installata: %s (priorita' %s)",
                                 rule_name, PRIO_FIREWALL)

            elif action == "allow":
                # La regola autorizza l'avvio del flusso e viene valutata dal controller.
                self.allow_rules.append(rule)
                allow_count += 1
                self.logger.info("Regola ALLOW caricata: %s", rule_name)

            else:
                # Rete di sicurezza: la validazione dovrebbe aver gia' respinto questa azione
                skipped_count += 1
                self.logger.error(
                    "Regola %s NON installata: azione '%s' sconosciuta (ammesse: drop, allow)",
                    rule_id, action
                )

        self.logger.info("Regole statiche: %d drop, %d allow, %d saltate",
                         drop_count, allow_count, skipped_count)


    def flow_match(self,parser, ip_pkt, l4_pkt):
        fields = {
            "eth_type": 0x0800,
            "eth_dst": GW_MAC,
            "ipv4_src": ip_pkt.src,
            "ipv4_dst": ip_pkt.dst,
            "ip_proto": ip_pkt.proto,
        }
        if isinstance(l4_pkt, tcp.tcp):
            fields["tcp_src"] = l4_pkt.src_port
            fields["tcp_dst"] = l4_pkt.dst_port
        elif isinstance(l4_pkt, udp.udp):
            fields["udp_src"] = l4_pkt.src_port
            fields["udp_dst"] = l4_pkt.dst_port


        #se vogliamo fare qualcosa con icmp
        elif isinstance(l4_pkt, icmp.icmp):
            fields["icmpv4_type"] = l4_pkt.type
            fields["icmpv4_code"] = l4_pkt.code

        return parser.OFPMatch(**fields)

    #chiede il controller allo switch i contatori delle sue regole, ogni secondo
    def _monitor(self, dp):

        while True:

            dp.send_msg(dp.ofproto_parser.OFPFlowStatsRequest(  #chiedo le statistiche
                datapath=dp,
                table_id=dp.ofproto.OFPTT_ALL,  #deve prendere le statistiche da tutte le tabelle
                out_port=dp.ofproto.OFPP_ANY,  # qualsiasi porta
                out_group=dp.ofproto.OFPG_ANY,
                match=dp.ofproto_parser.OFPMatch())) #si chiede le statistiche di tutte le regole dello switch

            hub.sleep(1)


    @set_ev_cls(ofp_event.EventOFPFlowStatsReply, MAIN_DISPATCHER)
    def on_flow_stats(self, ev):


        if ev.msg.flags & ev.msg.datapath.ofproto.OFPMPF_REPLY_MORE:
            # Se ci sono altre risposte in arrivo, accumula i dati e esci
            self.reply_buf.extend(ev.msg.body)
            return

        else:
            # Tutte le risposte sono arrivate, unisci con i dati accumulati
            stats = self.reply_buf + ev.msg.body
            self.reply_buf.clear()  # svuota il buffer per la prossima richiesta

            self._update_dos(ev.msg.datapath, stats)


    def _update_dos(self, dp, stats):


        elapsed= time.time() - self.last_sample if self.last_sample else 1
        self.last_sample = time.time()

        current_keys = set()
        for stat in stats:
            if stat.priority == PRIO_ROUTE and stat.match.get("ipv4_src"):
                flow_key = json.dumps(stat.match.to_jsondict(), sort_keys=True)
                current_keys.add(flow_key)
                prev_count = self.flow_counts.get(flow_key, 0)
                delta = stat.packet_count - prev_count
                if delta < 0:
                    delta = stat.packet_count   # contatore ricreato: conta tutto

                src = stat.match.get("ipv4_src")
                if src is None or self.zone_of(src) != 4:
                    continue   # conta il DoS solo per le sorgenti nella zona EXT (porta 4)

                self.ip_total[src] = self.ip_total.get(src, 0) + delta
                self.flow_counts[flow_key] = stat.packet_count

        # dimentica i flussi che non compaiono piu' nella risposta
        self.flow_counts = {k: v for k, v in self.flow_counts.items() if k in current_keys}

        suspicious = self.dos.update(dict(self.ip_total), elapsed)
        for ip in suspicious:
            if self.blocked.get(ip, 0) > time.time():
                continue   # blocco ancora attivo: non rifare il drop
            self.block_source(dp, ip, dos.BLOCK_SECONDS)


    # aggiungo reason="DoS" come default così il DoS funziona come prima,
    # ma dal port scan posso passare reason="Port scan" per scriverlo chiaro nel log

    def block_source(self, dp, ip, seconds, reason="DoS"):
        # Un blocco nuovo non deve mai accorciare un blocco gia' attivo piu' lungo.
        remaining = self.blocked.get(ip, 0) - time.time()
        if remaining > seconds:
            seconds = int(remaining) + 1
        ofp = dp.ofproto
        parser = dp.ofproto_parser
        match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=PRIO_FIREWALL,
                                      match=match, instructions=[],
                                      hard_timeout=seconds,
                                      flags=ofp.OFPFF_SEND_FLOW_REM))
        self.logger.warning("%s rilevato da %s: bloccato per %s s", reason, ip, seconds)

        self.blocked[ip] = time.time() + seconds
        self.block_reasons[ip] = reason