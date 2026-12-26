
import time

# cerco di spiegare bene il codice: con "utente" intendo un dispositivo
# questo file controlla che nessuno provi a fingersi un altro dispositivo
# (o peggio il gateway) usando lo stesso IP con un MAC o una porta diversi


BINDING_TIMEOUT = 300   # dopo 5 minuti di silenzio dimentico un utente (così se cambia porta/scheda si riprende)
CLEANUP_INTERVAL = 60   # ogni quanti secondi faccio pulizia nel dizionario per buttare via i dati vecchi
MAX_HOSTS = 1024        # numero massimo di utenti dinamici in memoria (evita che il dizionario cresca all'infinito)


class ArpSpoofDetector:

    # all'inizio preparo:
    # - gw_ips: gli IP dei gateway (che nessun utente può usare)
    # - gw_mac: il MAC del gateway (che nessun utente può usare)
    # - static_bindings: eventuali associazioni fisse {ip: (mac, porta)} per host critici es. server
    def __init__(self, gw_ips=(), gw_mac=None, static_bindings=None,
                 timeout=BINDING_TIMEOUT, max_hosts=MAX_HOSTS):
        self.gw_ips = set(gw_ips)
        self.gw_mac = self._normalizza_mac(gw_mac) if gw_mac is not None else None
        self.timeout = timeout
        self.max_hosts = max_hosts
        self.hosts = {}      # dizionario dinamico: {ip: (mac, porta, ultimo_orario)}
        self.last_cleanup = 0

        # salvo le eventuali associazioni statiche già normalizzate (non scadono mai)
        self.static_bindings = {}
        for ip, (mac, port) in (static_bindings or {}).items():
            self.static_bindings[ip] = (self._normalizza_mac(mac), port)

    def _normalizza_mac(self, mac):
        # rende il MAC uniforme: tutto minuscolo e con ":" al posto di "-"
        if not isinstance(mac, str):
            return ""
        return mac.strip().lower().replace("-", ":")

    def _mac_non_valido(self, mac):
        # controlla che il MAC abbia 6 coppie esadecimali da 2 caratteri ciascuna
        # e che non sia nullo, broadcast o multicast
        parti = mac.split(":")
        if len(parti) != 6:
            return True
        for coppia in parti:
            if len(coppia) != 2 or not all(c in "0123456789abcdef" for c in coppia):
                return True
        if mac == "00:00:00:00:00:00" or mac == "ff:ff:ff:ff:ff:ff":
            return True
        # nei MAC multicast il primo byte è sempre dispari
        return int(parti[0], 16) % 2 == 1

    # zone_ok è OBBLIGATORIO (niente default): così chi chiama check() non può dimenticarlo
    def check(self, ip_src, mac_src, in_port, zone_ok, eth_src=None, now=None):
        """Controlla se un pacchetto ARP o IP ha dati sospetti.

        Restituisce una stringa con il motivo se è spoofing, oppure None se è tutto ok.
        """

        now = time.monotonic() if now is None else now
        self._cleanup(now)

        # normalizzo il MAC sorgente e verifico che sia un vero MAC di un dispositivo
        mac = self._normalizza_mac(mac_src)
        if self._mac_non_valido(mac):
            return f"MAC sorgente non valido ({mac})"

        # controllo 1 (solo per ARP): il MAC nella busta Ethernet deve combaciare
        # con quello scritto dentro il pacchetto ARP
        if eth_src is not None and self._normalizza_mac(eth_src) != mac:
            return "MAC Ethernet diverso dal MAC ARP"

        # controllo 2: nessun utente può usare il MAC del gateway
        if self.gw_mac is not None and mac == self.gw_mac:
            return "MAC del gateway usato da un dispositivo"

        # quando un dispositivo si accende può mandare un ARP con IP 0.0.0.0: è normale, lo ignoro
        if ip_src == "0.0.0.0":
            return None

        # controllo 3: nessun utente può dichiararsi con l'IP di un gateway
        if ip_src in self.gw_ips:
            return "IP del gateway usato da un dispositivo"

        # controllo 4: l'IP deve appartenere davvero alla zona della porta da cui entra
        if not zone_ok:
            return "IP sorgente fuori dalla zona della porta"

        # controllo 5: se questo IP ha un'associazione statica (es. server), uso quella
        # e non la faccio mai scadere né sovrascrivere
        if ip_src in self.static_bindings:
            static_pair = self.static_bindings[ip_src]
            if static_pair != (mac, in_port):
                return f"violazione associazione statica per {ip_src}: atteso {static_pair}, arrivato {(mac, in_port)}"
            return None

        # controllo 6: guardo se questo IP lo avevo già visto nel dizionario dinamico
        conosciuto = self.hosts.get(ip_src)

        # se il vecchio dato è scaduto (5 minuti di silenzio), lo butto via e lo tratto come nuovo
        if conosciuto is not None and now - conosciuto[2] >= self.timeout:
            self.hosts.pop(ip_src, None)
            conosciuto = None

        # se è la prima volta che vedo questo IP (o era scaduto), me lo segno
        if conosciuto is None:
            # se il dizionario è pieno, elimino l'utente fermo da più tempo per fare spazio
            # (limite teorico noto: inondando con >1024 IP finti si può far uscire un utente vecchio)
            if len(self.hosts) >= self.max_hosts and self.hosts:
                piu_vecchio = min(self.hosts, key=lambda ip: self.hosts[ip][2])
                self.hosts.pop(piu_vecchio, None)
            self.hosts[ip_src] = (mac, in_port, now)
            return None

        # se lo conoscevo già, ma ora ha un MAC o una porta diversa, è sospetto!
        # non aggiorno self.hosts, così non sovrascrivo il dato vero (né gli rinnovo la scadenza)
        if (conosciuto[0], conosciuto[1]) != (mac, in_port):
            return f"cambio sospetto per {ip_src}: prima {(conosciuto[0], conosciuto[1])}, ora {(mac, in_port)}"

        # se MAC e porta sono gli stessi di prima, è tutto regolare: aggiorno solo l'orario
        self.hosts[ip_src] = (mac, in_port, now)
        return None

    # dimentica un utente dinamico (non tocca quelli statici)
    def forget(self, ip):
        self.hosts.pop(ip, None)

    # ogni 60 secondi butta via gli utenti dinamici che non si fanno sentire da 5 minuti
    def _cleanup(self, now):
        if now - self.last_cleanup < CLEANUP_INTERVAL:
            return

        expired = [
            ip for ip, (_, _, last_seen) in self.hosts.items()
            if now - last_seen >= self.timeout
        ]
        for ip in expired:
            self.hosts.pop(ip, None)

        self.last_cleanup = now