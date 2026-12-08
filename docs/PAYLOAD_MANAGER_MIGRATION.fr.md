# nanoFirewall Encore — passer de local/ à repo/ pour les mises à jour et l'autoload

**Firmware PS5 13.60.** Payload Manager ne considère pas l'installation manuelle local/nanofirewall comme une installation du dépôt repo/nanofirewall-encore@… : afficher **Installer** dans le catalogue est normal.

## Première installation — installer directement depuis le catalogue

Si **Payload Manager est déjà installé**, inutile de passer par le ZIP/FTP ou `local/nanofirewall`. Ouvre **Paramètres → Gérer les sources → Ajouter une source**, colle `https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json` (ou le miroir `https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json` ; **pas les deux**), actualise et clique sur **Installer nanoFirewall-Encore**. Cela crée directement le slot `repo/nanofirewall-encore@…` avec l'ELF de la release stable actualisée.

Lors du premier lancement, l'ELF tente de créer `/data/nanofirewall/` et ses neuf ressources embarquées si le répertoire est absent ; le chemin de compatibilité absolu a passé les tests hôtes/SDK mais **une PS5 sans installation préalable reste à qualifier matériellement**. Si la préparation échoue, consulte les journaux puis utilise si nécessaire le ZIP complet comme alternative, sans lancer un deuxième résident. Contrôle le mode et un redémarrage normal avant l'autoload. [Guide complet](INSTALL.md).

## Ajouter une seule source

Ouvrir **Payload Manager → Paramètres → Gérer les sources → Ajouter une source**, puis coller **une seule URL** :

- Principale : https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json
- Miroir : https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json

Chaque source liste **nanoDNS et nanoFirewall**. Ne pas ajouter les deux : l'URL est intégrée à l'identité de l'installation. Actualiser le catalogue si nécessaire. Ses champs URL, version et checksum pointent vers l'**ELF officiel de la dernière release stable**, avec SHA-256, et non vers la DEV.

## Migrer l'autoload sans deux firewalls

1. **Sauvegarder** /data/pldmgr/payloads/local/nanofirewall/nanofirewall.elf, /data/nanofirewall/nanofirewall.ini, les listes, bases personnalisées et /data/pldmgr/autoload.txt. Garder l'ancien ELF pour retour arrière.
2. Dans **Autoload**, **désactiver local/nanofirewall** ainsi que toute autre instance autonome. Désactiver l'autoload ne termine pas le résident en cours.
3. Dans le catalogue, choisir nanoFirewall-Encore puis **Installer**. **Ne pas cliquer sur Lancer** tant qu'une autre instance est active : elles peuvent se disputer IPFW et les routes réseau.
4. Vérifier la nouvelle entrée dans la bibliothèque sous la forme **repo/nanofirewall-encore@…**. Seule cette entrée liée à la source recevra les mises à jour du dépôt.
5. **Uniquement si le cycle d'alimentation a été vérifié et que le risque est accepté**, activer l'autoload pour ce nouveau **repo/** et laisser **local/** désactivé. Ne pas activer un second démarrage via WebKit Autoloader ou nanoSUITE.
6. Éteindre complètement puis redémarrer normalement. Vérifier la version, le mode et **une seule instance** dans /data/nanofirewall/nanofirewall.log.
7. Si la session et l'arrêt sont concluants, retirer éventuellement le seul **slot** local. **Ne jamais supprimer /data/nanofirewall/** : il héberge les réglages, bases et journaux.

## Mettre à jour et revenir en arrière

Dans la fiche du payload **repo/**, le bouton **Mettre à jour** compare le numéro de version et le checksum officiel. Il met à jour le slot lié au dépôt, **jamais** l'ancienne copie locale. Ne pas démarrer un nouvel ELF par-dessus le firewall encore résident.

Pour revenir à la version précédente, désactiver l'autoload **repo/**, réactiver **une seule** entrée locale conservée, puis éteindre et redémarrer. Préserver la configuration. Si nanoDNS est aussi utilisé, mettre nanoFirewall avant nanoDNS seulement après validation du démarrage.

**Limites :** la réussite du démarrage et le chemin de routage IPv4 sur firmware 13.60 ne qualifient pas encore l'extinction, le repos, le réveil de la manette, toutes les voies WAN ou les autres versions. En cas de doute, garder l'autoload désactivé.

Voir [notes de release v0.1.3](releases/v0.1.3.fr.md) et [version anglaise](PAYLOAD_MANAGER_MIGRATION.md).
