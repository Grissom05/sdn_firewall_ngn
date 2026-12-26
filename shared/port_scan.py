import time

#cerco di spiegare ebene il codice in modo che si capisca con utente intendo un dispositivo 


PORTE_DISTINTE_LIMIT = 20 # quante porte diverse un utente può provare prima di essere bloccato (alla 21ª scatta)
FINESTRA_SECONDI = 10     # quanti secondi guardo indietro (dopo 10 secondi mi dimentico i vecchi tentativi)
BLOCK_SECONDS = 30        # per quanti secondi blocco l'utente se fa port scan
CLEANUP_INTERVAL = 60     # ogni quanti secondi faccio pulizia nel dizionario per buttare via i dati vecchi


class PortScanDetector:

    # il nostro programma tiene in considerazione che se io tocco più di 20 porte suona allarme
    # inoltre guardo solo quello ch accadein un intervallo di 10 secondi

    def __init__(self, limit=PORTE_DISTINTE_LIMIT, window=FINESTRA_SECONDI):
        self.limit = limit
        self.window = window
        self.history = {} #creo un dizionario vuoto dove annoto i vari accessi per ogni utente
        self.last_cleanup = 0 #setto a 0 (deafult) ultima pulizia del quaderno

    def update(self, ip_src, dst_port, now=None, protocol=None):
        """Registra un tentativo verso una porta destinazione."""

        # suppongo che non ci sia nessuna porta di destinazione e quindi falso allarme
        if dst_port is None:
            return False

        # controllo orologio e verifico se devo o meno pulire il quadrerno (scadere dei 60 secondi)
        now = time.monotonic() if now is None else now
        self._cleanup(now)

        key = (protocol, dst_port)
        porte = self.history.setdefault(ip_src, {})

        # questa è forsela parte piu difficile da capire: usando una lista io prendo tutte le porte che 
        # sono state toccate piu di 10 secondi fa e le tolgo. Pk una lista? pk non si può modificare un dizionario 
        # mentre ci si itera sopra
        expired = [
            port_key for port_key, last_seen in porte.items()
            if now - last_seen >= self.window
        ]

        for port_key in expired:
            porte.pop(port_key, None)

        # salvo ovviamentela porta appena toccata all'interno del dizionario,
        # ma solo la prima volta: se la ritocca non rinnovo l'orario, altrimenti
        # la finestra non scadrebbe mai
        porte.setdefault(key, now)

        # conto quante porte diverse l'utente ha toccato. se sono 21 scatta ALLARME altrimenti no
        if len(porte) > self.limit:
            self.forget(ip_src)
            return True
        
        return False


    # questa funzione viene usate per eliminare dal dizionario le infriomazioni in merito 
    # a un determinato utente con un determinato IP. Lo uso in due momenti:
    # 1. dopo aver rilvato port scan (in update)
    # 2. quando scade il blocco temporaneo di 30 secondi (in l3_firewall.py, on_flow_removed)

    def forget(self, ip):
        self.history.pop(ip, None)

    

    # questa funzione serve per fare pulizia generale nel dizionario ogni 60 secondi.
    # se tanti utenti toccano 1 o 2 porte e poi spariscono, altrimenti rimarrebbero
    # salvati per sempre in memoria anche se non inviano più nulla
    
    def _cleanup(self, now):

        # controllo se sono passati almeno 60 secondi dall'ultima pulizia, altrimenti esco subito
        if now - self.last_cleanup < CLEANUP_INTERVAL:
            return

        # scorro tutti gli utenti presenti nel dizionario (uso list() perché non si può
        # modificare un dizionario mentre ci si itera sopra)
        for ip in list(self.history):
            # stessa logica di update: metto in una lista le porte toccate da 10 secondi o più
            expired = [
                port_key for port_key, last_seen in self.history[ip].items()
                if now - last_seen >= self.window
            ]

            for port_key in expired:
                self.history[ip].pop(port_key, None) # elimino dal dizionario ogni porta scaduta

            # se a questo utente non rimane più nessuna porta salvata, cancello l'intero utente
            if not self.history[ip]:
                self.history.pop(ip, None)

        self.last_cleanup = now # salvo l'orario di questa pulizia


