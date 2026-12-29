# Politica di sicurezza

OpsKey gestisce credenziali (vault cifrato, chiavi SSH, token LLM), quindi
le segnalazioni di sicurezza sono benvenute e prese sul serio.

**Stato onesto del progetto:** codice open source, non ancora sottoposto ad
audit esterno. Non presentarlo come verificato da terzi.

## Come segnalare una vulnerabilità

Scrivi a **security@ctrlcode.net** (indirizzo da compilare prima della
pubblicazione) oppure usa la funzione "Report a vulnerability" dei GitHub
Security Advisories del repository. Non aprire issue pubbliche per problemi di
sicurezza.

Includi: versione o commit, sistema operativo, passi per riprodurre, impatto
stimato. Non servono exploit completi.

## Nel perimetro

- Vault: cifratura, derivazione chiave, gestione e azzeramento dei segreti.
- Connessioni SSH/SFTP: autenticazione, verifica delle chiavi host.
- Gestione di chiavi e token (incluso il client LLM) e loro esposizione nei log.
- Configurazione Tauri: CSP, permessi/capability, comandi IPC.
- Catena di build e rilascio (workflow CI, firma degli artefatti).

## Fuori perimetro

- Vulnerabilità che richiedono già il pieno controllo della macchina o
  dell'account utente.
- Problemi nei server remoti o nei provider LLM a cui ci si collega.
- Azioni compiute dall'assistente con l'accesso completo attivato dall'utente
  (comandi, file, server MCP, prompt injection): sono un rischio accettato,
  descritto nel whitepaper. Restano nel perimetro l'attivazione senza conferma,
  l'uso degli strumenti ad accesso spento e l'arrivo di segreti del vault all'agente.
- Segnalazioni puramente teoriche senza impatto dimostrabile, o su
  dipendenze già note e non raggiungibili dal codice.

## Tempi di risposta indicativi

Progetto mantenuto con risorse limitate, tempi non garantiti:

- conferma di ricezione: entro 7 giorni;
- valutazione iniziale: entro 14 giorni;
- correzione o piano di rientro: di norma entro 90 giorni, con
  divulgazione concordata.

Le versioni supportate sono solo l'ultima rilasciata.
