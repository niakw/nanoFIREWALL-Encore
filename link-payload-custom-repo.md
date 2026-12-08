# Encore — Custom Payload Manager repository

## Français

**Une seule source suffit pour les deux applications.** Dans le gestionnaire de payloads, ouvrez **Settings → Manage Sources → Add Source**, puis collez l'un des liens directs ci-dessous.

- **Source nanoDNS-Encore :** https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/payloads.json
- **Miroir nanoFirewall-Encore :** https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/payloads.json

Les deux sources recensent les deux applications : inutile de les ajouter toutes les deux.

**ELF individuels, si vous préférez une installation manuelle :**
- nanoDNS-Encore : https://raw.githubusercontent.com/niakw/nanoDNS-Encore/main/payloads/nanodns.elf
- nanoFirewall-Encore : https://raw.githubusercontent.com/niakw/nanoFIREWALL-Encore/main/payloads/nanofirewall.elf

Cette archive d'installation contient déjà l'ELF de son application, dans `data/pldmgr/payloads/local/<application>/<application>.elf`. Le catalogue distant sert aux installations et mises à jour gérées par Payload Manager. Ne lancez pas plusieurs exemplaires du même service résident ni sa version autonome simultanément avec son intégration dans nanoSUITE. Vérifiez le firmware et la configuration avant tout autoload.

**Important :** les ELF de `main` sont des candidats issus des CI réussies, non des releases officielles ni une preuve de qualification matérielle. Un processus actif ne garantit pas à lui seul un filtrage effectif.

## English

**One source provides both apps.** In Payload Manager open **Settings → Manage Sources → Add Source**, then paste either JSON URL shown above. Both files list nanoDNS-Encore and nanoFirewall-Encore, so add only one source.

The direct ELF links above support manual installation. This installation archive already includes its own application's ELF at `data/pldmgr/payloads/local/<application>/<application>.elf`. Check firmware suitability and configuration before autoload, and do not run duplicate resident instances or a standalone app alongside its nanoSUITE integration.

ELFs on `main` are successful-CI candidates, **not official releases or proof of hardware qualification**. A running process does not prove that filtering is active.
