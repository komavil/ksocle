# Implémentations de référence (figées)

Copies à l'identique, prises aux tags publiés, des deux lignées de l'écriture `.kbak` qui existaient avant ksocle :

| Fichier | Source | Utilisée par |
|---|---|---|
| `kbmc_0_4_2.py` | `kbmc` tag `v0.4.2`, `kbmc/appbackup.py` (identique dans kassette 0.3.0 et kigrate 0.3.1) | appliances |
| `kyslog_1_6_2_kbak.py`, `messages_kyslog_1_6_2.py` | `kyslog` tag `v1.6.2`, `site/app/socle/` (identiques dans kisk 1.6.2 et automation 1.1.1) | applis en conteneur |

Seule modification : l'import relatif de `messages` de la copie kyslog, rendu absolu. Ne jamais les corriger ici :
elles servent à prouver que ksocle lit leurs fichiers et qu'elles lisent ceux de ksocle (`tests/test_croise.py`).
Les fichiers `.kbak` de `tests/donnees/` viennent en plus de kastel 0.4.0, kstore-vcenter 1.1.7 et kstore 1.7.8
(`tools/fabriquer-references.py`).
