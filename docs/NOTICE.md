# Mentions de tiers

## Géolocalisation des adresses IP

Ce produit utilise la base **DB-IP Lite (IP to City Lite)**, © DB-IP.com, publiée sous licence
[Creative Commons Attribution 4.0 International (CC BY 4.0)](https://creativecommons.org/licenses/by/4.0/).

Attribution exigée (lien vers db-ip.com sur les pages qui affichent des résultats de la base) :

> [IP Geolocation by DB-IP](https://db-ip.com)

- Où elle s'applique : la carte des attaques de l'interface (pied de page de la carte) et toute
  page ou export qui afficherait un pays, une ville ou des coordonnées issus de la base.
- La base n'est pas versionnée dans ce dépôt ; `scripts/refresh_geoip.py` la télécharge depuis
  l'hôte officiel et écrit la mention de licence dans `data/geoip/dbip-city-lite.json`.
- Les résultats sont approximatifs (niveau ville, au mieux). Ils ne servent qu'à l'affichage et
  ne décident jamais d'une sévérité ni d'une règle.
