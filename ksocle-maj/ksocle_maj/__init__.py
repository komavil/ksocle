# SPDX-License-Identifier: AGPL-3.0-or-later
"""ksocle-maj — service de mise à jour des applis livrées en Docker Compose.

Seul détenteur de l'accès au moteur Docker (par un proxy de socket filtrant), il ne sait faire qu'une chose : passer
les conteneurs des services nommés du projet Compose de SON appli à une version plus récente de SON image, après
contrôle de l'empreinte annoncée par la release, vérifier leur santé et revenir en arrière si elle échoue. L'appli lui
parle en HTTP sur un réseau interne avec un jeton partagé ; elle ne touche jamais au socket.

Bibliothèque standard seulement. Guide : ksocle/docs/integration.md, « Mise à jour en Docker : ksocle-maj ».
"""
__version__ = '0.1.1'
