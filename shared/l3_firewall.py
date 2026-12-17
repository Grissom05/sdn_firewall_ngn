"""
Cosa fa:
  - risponde agli ARP per gli IP dei gateway (ARP proxy)
  - impara IP -> (MAC, porta) dai pacchetti che vede
  - instrada i pacchetti tra le zone installando regole sullo switch

Priorita' delle regole sullo switch:
    0 = tutto cio' che non conosce -> controller
   10 = inoltro tra le zone (questo file)
  100 = blocchi del firewall
"""

import ipaddress
import firewall_rules
import os

from ryu.base import app_manager  # framework del controller
from ryu.controller import ofp_event
from ryu.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from ryu.ofproto import ofproto_v1_3
from ryu.lib.packet import packet, ethernet, arp, ipv4, ether_types


GW_MAC = "02:00:00:00:00:01"  # MAC virtuale del gateway, uguale per tutte le zone


# porta OpenFlow -> (rete della zona, IP del gateway)
ZONES = {
    1: (ipaddress.ip_network("10.0.1.0/24"), "10.0.1.1"),       # indirizzo gateway LAN1
    2: (ipaddress.ip_network("10.0.2.0/24"), "10.0.2.1"),       # indirizzo gateway LAN2
    3: (ipaddress.ip_network("10.0.3.0/24"), "10.0.3.1"),       # indirizzo gateway LAN3 (server)
    4: (ipaddress.ip_network("203.0.113.0/24"), "203.0.113.1")  # indirizzo gateway EXT
}

GW_IPS = {gw for _, gw in ZONES.values()}  # crea un set con tutti gli IP dei gateway, per rispondere agli ARP


# Priorità delle regole
PRIO_MISS = 0    # regola di default: manda al controller tutto ciò che non conosce
PRIO_ROUTE = 10  # inoltro tra zone
PRIO_FIREWALL = 100


class L3Firewall(app_manager.RyuApp):

    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]  # versione di OpenFlow da usare

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)

        self.hosts = {}  # IP -> (MAC, porta): memoria degli host conosciuti dal controller
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def on_switch_connected(self, ev):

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

        self.logger.info("Switch %s connesso", dp.id)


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


    def add_flow(self, dp, priority, match, actions):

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
            instructions=instructions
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
        if arp_pkt:
            self.handle_arp(dp, in_port, arp_pkt)

        elif ip_pkt:
            self.handle_ip(dp, msg, in_port, eth, ip_pkt)

    def handle_arp(self, dp, in_port, a):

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

    def handle_ip(self, dp, msg, in_port, eth, ip):

        ofp, parser = dp.ofproto, dp.ofproto_parser

        self.hosts[ip.src] = (eth.src, in_port)  # impara il mittente

        if eth.dst != GW_MAC:
            return  # non è destinato al gateway: non va instradato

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

        # Azioni da eseguire per inoltrare il pacchetto
        actions = [
            parser.OFPActionDecNwTtl(),
            parser.OFPActionSetField(eth_src=GW_MAC),  # indirizzo MAC del gateway
            parser.OFPActionSetField(eth_dst=dst_mac),
            parser.OFPActionOutput(out_port)  # esce dalla porta della zona di destinazione
        ]

        # Crea una regola che riconosce i pacchetti diretti a questo IP
        match = parser.OFPMatch(
            eth_type=0x0800,
            eth_dst=GW_MAC,
            ipv4_dst=ip.dst
        )

        self.add_flow(dp, PRIO_ROUTE, match, actions)

        self.logger.info(
            "Route installata: verso %s -> porta %s (%s)",
            ip.dst, out_port, dst_mac
        )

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
            if msg.reason == ofproto_v1_3.OFPRR_HARD_TIMEOUT:
                self.logger.info("Regola scaduta (priorita' %s): il blocco e' finito",
                             msg.priority)

    def install_static_rules(self, dp):

        parser = dp.ofproto_parser
        ofp = dp.ofproto

        try:
            rules = firewall_rules.load_rules(firewall_rules.RULES_FILE)
        except firewall_rules.RuleError as e:
            self.logger.error("Errore nel caricamento delle regole: %s", e)
            return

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
                # Il pacchetto va al controller, che lo inoltra e installa la route
                actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER,
                                                  ofp.OFPCML_NO_BUFFER)]
                self.add_flow(dp, PRIO_ALLOW, match, actions)
                allow_count += 1
                self.logger.info("Regola ALLOW installata: %s (priorita' %s)",
                                 rule_name, PRIO_ALLOW)

            else:
                # Rete di sicurezza: la validazione dovrebbe aver gia' respinto questa azione
                skipped_count += 1
                self.logger.error(
                    "Regola %s NON installata: azione '%s' sconosciuta (ammesse: drop, allow)",
                    rule_id, action
                )

        self.logger.info("Regole statiche: %d drop, %d allow, %d saltate",
                         drop_count, allow_count, skipped_count)