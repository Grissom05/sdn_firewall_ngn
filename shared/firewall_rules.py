import ipaddress
import json
import os
from typing import Dict, List, Tuple


RULES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "regole.json")
# Priorita' dei blocchi: deve restare SOPRA l'inoltro (10) di l3_firewall.py
PRIO_FIREWALL = 100

# Campi obbligatori di una regola (vedi il formato in rules.json)
REQUIRED_FIELDS = ("id","name_rule","description", "ip_src", "ip_dst", "port", "protocol", "action", "timeout")

VALID_ACTIONS = ("drop","allow")  # azioni possibili
VALID_PROTOS = ("tcp", "udp", "icmp","any")

# Numeri dei protocolli nell'intestazione IP
PROTO_NUMBERS = {"icmp": 1, "tcp": 6, "udp": 17}


class RuleError(Exception):
    """Sollevata quando una regola non e' valida. Il messaggio deve dire
    QUALE regola (id) e QUALE campo e' sbagliato."""




def load_rules(path: str):
    try:
        with open(path, "r") as f:
            rules = json.load(f)
    except FileNotFoundError:
        raise RuleError(f"File {path} non trovato")
    except json.JSONDecodeError as e:
        raise RuleError(f"Errore nel parsing del file {path}: {e}")

    if not isinstance(rules, list):
        raise RuleError(f"Contenuto del file {path} non è una lista")   


    validate_rules(rules)
    return rules



def validate_rule(rule: Dict) -> None:
    """Controlla UNA regola. Non restituisce nulla: se e' valida passa,
    altrimenti solleva RuleError.
"""
    for field in REQUIRED_FIELDS:
        if field not in rule:
            raise RuleError(f"Regola {rule.get('id', 'sconosciuta')}: campo obbligatorio '{field}' mancante")

    if rule["action"] not in VALID_ACTIONS:
        raise RuleError(f"Regola {rule.get('id', 'sconosciuta')}: azione '{rule['action']}' non valida")

    if rule["protocol"] not in VALID_PROTOS:
        raise RuleError(f"Regola {rule.get('id', 'sconosciuta')}: protocollo '{rule['protocol']}' non valido")

    try:
        parse_network(rule["ip_src"]) #vedere se l'indirizzo IP è valido
        parse_network(rule["ip_dst"])


    except ValueError as e:
        raise RuleError(f"Regola {rule.get('id', 'sconosciuta')}: indirizzo IP non valido: {e}")

    if rule["port"] is not None:
        if not isinstance(rule["port"], int) or not (1 <= rule["port"] <= 65535):
            raise RuleError(f"Regola {rule.get('id', 'sconosciuta')}: porta '{rule['port']}' non valida")

    if rule["protocol"] == "icmp" and rule["port"] is not None:
        raise RuleError(f"Regola {rule.get('id', 'sconosciuta')}: porta non valida per protocollo ICMP")


    t = rule["timeout"]
    if isinstance(t, bool) or not isinstance(t, int) or t < 0:
        raise RuleError(f"Regola {rule.get('id', 'sconosciuta')}: timeout '{t}' non valido (intero >= 0)")

    # quest se implementeremo qualcosa a cui serve l'icmp: esempio icmp flood

    def rule_timeout(rule: Dict) -> int:
        return rule["timeout"]


def validate_rules(rules: List[Dict]) -> None:
    """Controlla tutte le regole e anche le cose che riguardano l'insieme.
"""     

    seen_ids = set()
    for rule in rules:
        validate_rule(rule)
        if(rule["id"] in seen_ids):
            raise RuleError(f"Regola {rule.get('id', 'sconosciuta')}: ID duplicato")
        seen_ids.add(rule["id"])



def parse_network(value: str):
    """Converte "any", un IP o una rete CIDR in (indirizzo, maschera).

    Esempi attesi:
      "any"           -> None                      (nessun vincolo)
      "10.0.0.0/8"    -> ("10.0.0.0", "255.0.0.0")
      "203.0.113.100" -> ("203.0.113.100", "255.255.255.255")

    
    """

    if value == "any":
        return None

    ipaddrCompl = ipaddress.ip_network(value, strict=False)    #strict=False permette di accettare anche indirizzi di rete con bit host impostati

    ip_addr_netw = ipaddrCompl.network_address
    ip_mask_netw = ipaddrCompl.netmask   #estraggo la maschera di rete

    return (str(ip_addr_netw), str(ip_mask_netw))   #ritorno una tupla di stringhe
    


def proto_to_number(proto: str):
   
    if proto == "any":
        return None
    return PROTO_NUMBERS.get(proto)  #il protocol number sarebbe identificativo presente nell'header di un pacchetto ip che idenfica il protocollo di livello superiore
    # es: 6 = TCP, 17 = UDP
     



def rule_to_match_fields(rule: Dict):
    """Traduce una regola in un dizionario di campi pronto per OFPMatch.

    Il controller fara':  parser.OFPMatch(**rule_to_match_fields(regola))

    I nomi delle chiavi sono quelli di OpenFlow 1.3:
      eth_type, ip_proto, ipv4_src, ipv4_dst, tcp_dst, udp_dst

    """

    match_fields = {"eth_type": 0x0800}  # OpenFlow richiede sempre eth_type=IPv4

    ip_src = parse_network(rule["ip_src"])
    ip_dst = parse_network(rule["ip_dst"])

    if(ip_src is not None):

        match_fields["ipv4_src"] = ip_src

    

    if(ip_dst is not None):
        match_fields["ipv4_dst"] = ip_dst
    
        

    if(proto_to_number(rule["protocol"]) is not None):
        match_fields["ip_proto"] = proto_to_number(rule["protocol"])

    if(rule["port"] is not None):
        if(rule["protocol"]=="tcp"):
            match_fields["tcp_dst"] = rule["port"]

        if(rule["protocol"]=="udp"):
            match_fields["udp_dst"] = rule["port"]

    return match_fields

def rule_timeout(rule: Dict) -> int:
    """Secondi di vita della regola (0 = permanente)."""
    return rule["timeout"]
    
