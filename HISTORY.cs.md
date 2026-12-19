# Historie změn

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
