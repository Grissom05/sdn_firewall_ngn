


# Soglia: pacchetti al secondo per IP sorgente oltre cui si segnala un DoS.
# Da fissare nel README con la motivazione.
PACCHETTI_PER_SEC_LIMIT = 500

# Numero di campionamenti su cui fare la media del tasso.
# Serve a evitare falsi positivi da picchi isolati. Se dopo 3 volte i tassi sono maggiori di 500. BLOCK
WINDOW_SAMPLES = 3

# Durata del blocco temporaneo, in secondi (la usa il controller).
BLOCK_SECONDS = 30


class DosDetector:
    """Tiene la storia dei contatori per IP sorgente e calcola i tassi."""

    def __init__(self, limit=PACCHETTI_PER_SEC_LIMIT, window=WINDOW_SAMPLES):

        self.limit = limit
        self.window = window


        self.history_IP = {}  #ultimo totale visto per ogni IP
        self.history_rate = {} #lista degli ultimi tassi per ogni IP


        

    def update(self, samples, elapsed):
        """Aggiorna il rilevatore con un nuovo campionamento.

        samples: dict {ip_sorgente: pacchetti_totali}, dai contatori delle regole
        elapsed: secondi passati dal campionamento precedente

        Restituisce la lista degli IP sorgente che superano la soglia.


        """


        # gli IP non piu' presenti nei campionamenti vengono dimenticati (altrimenti dopo 10 minuti si ricorda ancora del vecchio totale)
        for ip in list(self.history_IP):
            if ip not in samples: #controlla se l'IP non e' piu' presente nei campionamenti
                self.forget(ip) #Se non c'è più, lo cancella da history_IP e history_rate

        IP_sospetti = []  #lista degli IP che superano la soglia
        for sample in samples:
            if sample not in self.history_IP:
                self.history_IP[sample] = samples[sample]
                self.history_rate[sample] = []
            else:
                
                #calcolando la differenza tra il campionamento attuale e quello precedente otteniamo il numero di pacchetti arrivati in quel periodo di tempo (elapsed)
                rate = (samples[sample] - self.history_IP[sample]) / elapsed  #campionamenti ogni secondo, quindi elapsed =1
                if rate < 0:
                    self.history_rate[sample] = []
                else:
                    self.history_rate[sample].append(rate)   #aggiungo il tasso 
                    if len(self.history_rate[sample]) > self.window:
                        self.history_rate[sample].pop(0)
                self.history_IP[sample] = samples[sample] #aggiornamento del contatore precedente con quello attuale


                if len(self.history_rate[sample]) == self.window:
                    media = sum(self.history_rate[sample]) / len(self.history_rate[sample])
                    if media > self.limit:
                        IP_sospetti.append(sample)
                        self.forget(sample)

        return IP_sospetti


        

    def forget(self, ip):
        """Dimentica un IP (per esempio dopo che il suo blocco e' scaduto).

       """
        self.history_IP.pop(ip, None)
        self.history_rate.pop(ip, None)