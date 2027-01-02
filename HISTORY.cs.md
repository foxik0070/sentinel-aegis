# Historie změn

## v2027.01.002

### Opravy

- Výstraha na DNS dotaz zase nese dotazované jméno (Suricata 7 i 8 ho píší do seznamu, který se zahazoval).
- Nastavení agenta nebo zapamatované spojení v nečekaném tvaru se ohlásí a ignoruje, místo aby zastavilo start.
- Plný disk spolu s chybou nftables už nezastaví hlášení.
- Limit velikosti hlášení snížený jedním odmítnutím (413) se po hodinách postupně zase zvětšuje.

### Zabezpečení

- Z podrobností HTTP, DNS a TLS posílá výstraha jen vyjmenovaná pole: těla požadavků a odpovědí (při zapnutém
  `http-body-printable` v Suricatě i hesla z formulářů) a certifikáty už sondu neopustí.

## v2027.01.001

### Novinky

- Domácí sítě, `never_block` a interval hlášení jde měnit v Sentinelu (superadmin, pro každou sondu). Sonda je sama
  zkontroluje, odmítne široké veřejné sítě a neznámé klíče, místní ochranu si ponechá a poslední přijaté hodnoty
  drží i po restartu. `remote_settings: false` je odmítá; porty a rozhraní zůstávají v místním souboru.

## 2026.12.022

### Dokumentace

- README a ukázkové nastavení: verze Pythonu, zbývající volby, cesta k tokenu agenta.

## 2026.12.021

### Opravy

- Stavový soubor s platným JSON jiného tvaru (`state.json`, `blocklist.json`) už nezabrání startu démona; ohlásí se a bere se jako poškozený.

## 2026.12.020

### Opravy

- Log zkrácený na místě, který do dalšího čtení přeroste starou pozici, se čte od začátku.
- Trvalá chyba nftables už nepřepisuje `blocklist.json` v každém cyklu.
- Neexistující soubor zadaný přes `-c` je chyba, ne tiché výchozí hodnoty.

### Vylepšení

- Při startu se do logu vypíše účinné nastavení.
- `systemctl reload sentinel-aegis` znovu načte konfiguraci; nepoužitelný soubor ponechá předchozí.

## 2026.12.019

### Opravy

- Blokace končící za mnoho let už nezpůsobí, že nft odmítne celý seznam.

### Vylepšení

- `--check` po řádcích ověří konfiguraci, práva a spojení; `--version` vypíše verzi.
- Nepřijaté hlášení se vysvětlí slovy; trvající chyba se napíše jednou a pak po hodině s počtem.
- Když žádný z nastavených portů není v mostu, hlásí se i síťové karty mostů.
- Hlášení nese jména zařízení (DHCP, mDNS), po zařízeních počty neexistujících a dlouhých jmen, stav členů mostu
  a synchronizace hodin, co zahodila blokovací pravidla, a číslo verze svého tvaru.

### Bezpečnost

- Jednotka je víc omezená (systémová volání, zapisovatelná a spustitelná paměť, log jádra, práva souborů).
- Adresy domácích sítí se nikdy nezahazují a seznam o více než 50 000 položkách se odmítne.
- Vypnuté ověřování certifikátu a prázdné `never_block` se při startu vypíšou; hlášení nese `tls_verify`.
- Hodnoty parametrů v URL (tokeny, hesla) se v nálezech před odesláním maskují.

### Opravy

- `--once` nemění pravidla nftables ani žádný soubor.
- Po startu před sítí nebo Suricatou se sonda na své IPv6 sítě a verzi Suricaty zeptá znovu s dalším hlášením.
- Aktualizace pravidel se hlásí až po doběhnutí jednotky a selhání jako selhání.
- Nepoužívané typy událostí se už neparsují.
- Statistiky Suricaty se přečtou, i když je jejich řádek delší než 64 KiB.
- Nálezy čekající na Sentinel se ukládají na disk: restart během výpadku ani nečekaná odpověď je už neztratí.
- Dosud nepotvrzená sonda si nálezy podrží a do logu napíše, že ji musí potvrdit superadmin.
- `blocking: false` blokování vypne; jiný tvar než true nebo false zastaví start s hláškou.
- Neznámé klíče, špatné typy a neplatné adresy v konfiguraci se při startu vypíšou.

## 2026.12.018

### Bezpečnost

- Nález nese počty paketů a bajtů svého spojení, aby Sentinel sám blokoval jen zdroj viděný v obou směrech; bez nich
  automaticky neblokuje nic.
- Sonda spuštěná dřív než síť už nezahazuje router ani jiné chráněné adresy: seznam použije, až síť zná, a kontroluje ho
  v každém cyklu.
- Přidán drop-in a popis, jak spouštět Suricatu pod neprivilegovaným uživatelem (instaluje je správce sondy).

### Opravy

- Jedna položka seznamu blokací s koncem mimo rozsah už nezastaví celý seznam.

## 2026.12.017

### Security

- Dlouhé texty od zařízení v síti už nezastaví hlášení: velikost hlášení je omezená a odmítnuté jako příliš velké se
  pošle znovu bez podrobností.

### Improvements

- Sonda hlásí stáří poslední události a statistik Suricaty, zda lze log číst, a volné místo tam, kde jsou logy; sondu,
  která nic nevidí, tak lze odlišit od zdravé.
- Právo číst logy a konfiguraci se obnovuje při každém startu: logy v RAM se po restartu stroje zase čtou.
- Provoz zařízení po IPv6 se počítá ve vlastních IPv6 sítích sondy, pokud konfigurace nějaké neuvádí.
- Hlásí se počet toků a jmen vynechaných nad limit.
- Čtou se DNS dotazy ze Suricaty 8.

### Fixes

- Při příliš mnoha tocích za minutu se vynechají nejmenší, ne poslední.
- Blokace, které z bridge odstranil restart nftables, se do minuty vrátí.
- Hodiny posunuté zpět už nezastaví hlášení.
- Události zapsané těsně před rotací logu se přečtou; jedna nečekaná událost už nezahodí zbytek.
- Čas upozornění se posílá v UTC.

## 2026.12.016

### Bezpečnost

- Sonda už neposílá token nešifrovaně: prosté `http://` na jiný stroj odmítne a nespustí se. Takové nastavení je potřeba
  převést na `https://`, nebo nastavit `sentinel.allow_http: true`. Instalací s `https://` se změna netýká.

## 2026.12.015

- **Bezpečnost:** nad limit alertů (500 za interval, 2000 čekajících na nedostupný server) se zahazují nejdřív ty
  nejméně závažné, takže záplava drobných už nevytlačí závažný. Zahozené se počítají.
- **Bezpečnost:** tabulka hardwarových adres drží nejvýš 2000 záznamů.

## 2026.12.014

- **Bezpečnost:** token sondy se při přesměrování ze strany serveru dál neposílá.
- Sonda hlásí práva, která si sama změřila (`root`, `limited`, `none`); zobrazí je Sentinel 163.

## 2026.12.013

- Připojení převzaté z konfigurace agenta si sonda pamatuje, takže přepsání toho souboru ji o něj nepřipraví.

## 2026.12.012

- **Nahromaděné události Suricaty se čtou po dávkách**, takže po delším výpadku nebo při záplavě už služba
  nepřekročí limit paměti a nezacyklí se.
- Soubor s tokenem čitelný jen pro skupinu (maska ACL oprávnění pro tuto službu) se už nehlásí ani nemění.

## 2026.12.011

- **Stavové hlášení teď obsahuje `running_as_root`** (jestli se povedlo nastavit ACL z verzí 009/010, nebo
  postinst balíčku spadl zpět na běh démona jako root): prostý boolean vedle zbytku stavu, žádná změna
  protokolu. Umožňuje Sentinelu ukázat stejný indikátor root/no-root u Aegis senzorů, jaký už má u agentů.

## 2026.12.010

- **Jen balíčkování: ACL z verze 009 chyběla ještě na dvou souborech**, které dřív zdarma pokrývala odebraná
  capabilita. Nalezeno při prvním skutečném nasazení (2026-12-23): bez čtení vlastního configu
  (`/etc/sentinel-aegis/config.yaml`, root 0600) se démon vůbec nespustil; bez configu agenta
  (`/etc/sentinel/agent_config.yaml`, záložní zdroj URL Sentinelu) se spustil, ale nedovolal se Sentinelu.
  Oba doplněny do stejného kroku ACL při instalaci/upgradu.

## 2026.12.009

- **Už nenese `CAP_DAC_READ_SEARCH`.** Capabilita obcházela kontrolu práv pro JAKÝKOLI soubor na stroji, ne jen
  ty dva, které doopravdy potřebovala (logy Suricaty, token agenta); nahrazena POSIX ACL, které dávají čtení
  přesně na tyto dva, nastavované balíčkem při instalaci i upgradu (i výchozí ACL na adresáři logů, takže rotace
  logů zůstává pokrytá).
  **Revize balíčku (nalezeno při prvním skutečném nasazení, 2026-12-23):** v seznamu ACL ještě chyběly další
  dva soubory, které capabilita dřív pokrývala zadarmo — vlastní config (`/etc/sentinel-aegis/config.yaml`,
  root 0600; bez něj se démon vůbec nespustil) a config agenta (`/etc/sentinel/agent_config.yaml`, záložní
  zdroj URL Sentinelu, když vlastní config žádnou nemá). Oba doplněny do stejného kroku při instalaci/upgradu.

## 2026.12.008

- **Cesta k tokenu agenta se už necachuje po celou dobu běhu procesu**, pokud není nastavená výslovně. Nalezeno
  naživo: agent přesunul svůj token (jednou, do vlastního adresáře), zatímco dlouho běžící senzor měl v paměti
  starou, už neexistující cestu, posílal prázdný token a server ho odmítal, dokud se sám nerestartoval.

## 2026.12.007

- **Opraveno:** stejný problém se zaseknutím instalace a bezpečností UID/GID vůči LDAP/SSSD jako u agenta
  2026.12.076 (sdílený kód balíčkování); pevné číslo účtu přesunuto do systémového rozsahu a kontroluje se podle
  čísla, ne podle jména.

## 2026.12.006

- **Démon sondy už neběží pod rootem.** Běží pod vlastním uživatelem `sentinel-aegis` jen se dvěma capabilities,
  které potřebuje: `CAP_NET_ADMIN` (blokovací pravidla nftables) a `CAP_DAC_READ_SEARCH` (token agenta, log
  Suricaty). Je-li k dispozici polkit 0.106 nebo novější, pravidlo mu dovolí samo spustit jednotku aktualizace
  pravidel; jinak, nebo když se uživatele nepodaří založit, se balíček jako dřív vrátí na roota.

## 2026.12.005

- **Soubor s tokenem:** při startu se soubor s tokenem, který mohou číst ostatní, zpřísní na `0600` a původní práva se zapíší do logu (token nikdy). Testy navíc hlídají frontu alertů: nejstarší první, žádné opakované odeslání po doručení, omezení na 2000 s ponecháním nejnovějších.

## 2026.12.004

- Adresa IPv6 s rozsahem (`fe80::1%eth0`) v seznamu blokací se přeskočí; dřív se dostala do množiny nft, nft transakci odmítl a nepoužila se žádná adresa ze seznamu.
- Adresa IPv4 zapsaná jako IPv6 (`::ffff:203.0.113.9`) se blokuje jako IPv4; dřív skončila v množině IPv6, kde na ni pravidla pro IPv4 nikdy nesedí.

## 2026.12.003

- Jednotka je `Type=notify` s watchdogem (zaseknutý démon se restartuje), omezená na dvě schopnosti a se zpřísněným sandboxem.
- Démon nikdy neblokuje výchozí brány, DNS servery, vlastní adresy, server Sentinelu a adresy z `never_block`, ať seznam od Sentinelu říká cokoli; vynechané záznamy hlásí i s důvodem (`skipped`).
- Více testů (ochrana, notifikace, shoda jednotky a démona).

## 2026.12.002

- Blokování na mostu: Sentinel posílá v odpovědi na hlášení seznam blokovaných adres (jen když se změnil); démon nahradí jednu tabulku nftables v rodině `bridge`, která zahazuje provoz z těchto adres i na ně. Záznamy samy vyprší, poslední seznam se obnoví při startu, použitá revize se hlásí zpět. `blocking.enabled: false` blokování vypne.
- Balíčky `.deb` / `.rpm` (kód v `/opt/sentinel-aegis`, unit `sentinel-aegis.service`, konfigurace ze vzoru, když chybí).
- README; návrhové dokumenty přesunuty do dokumentace Sentinelu.

## 2026.12.001

- Démon sondy: čte EVE a statistiky Suricaty, agreguje provoz po zařízeních, jména z DNS/TLS/HTTP a IDS alerty, hlásí zdraví sondy a vše do Sentinelu.
