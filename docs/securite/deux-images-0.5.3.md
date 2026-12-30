# Revue de sécurité : ksocle 0.5.3, appliances à deux images

Date : 2026-12-29. Partie ksocle de la revue à trois experts (application / API, système, attaquant) des appliances à deux
images ; rapport complet dans `socle-immuable`, `docs/securite/socle-0.0.1.md`. Périmètre : branche `socle-separe`.

**Aucun constat propre à ksocle.** Lu et vérifié :

- ligne « Socle » et versions affichées filtrées, texte toujours échappé ;
- état du socle fourni par l'appli : crochet en échec capturé, exécuté hors de la boucle asyncio ;
- `inventaire_image` ne lit que les listes de paquets de l'image, en lecture seule ;
- `tools/tester-applis.sh` ne traite aucune entrée non fiable.

Constat d'information (A-4, **corrigé**) : la page Sécurité pouvait afficher « à jour » d'après un miroir figé, dont la liste
signée est valide mais ancienne. La liste porte maintenant une date signée ; au-delà de 90 jours la ligne « Socle » dit
« À vérifier ». Tests : `test_ligne_socle_publication_ancienne`, `test_ligne_socle`.
