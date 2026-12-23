# Router Exposure Check, un original OVIA

## OVIA Inc Studio Lab

OVIA est un studio et un laboratoire qui conçoit, construit et exploite la technologie pour tout le monde, dans tout domaine : des systèmes qui répondent, apprennent, créent, immergent, sécurisent et durent, le tout géré de bout en bout.

Ce dépôt contient le vérificateur d'exposition des routeurs et appareils embarqués, construit par OVIA à partir de la veille CVE : un seul balayage sur un inventaire d'appareils fourni par l'opérateur, couvrant deux divulgations de décembre 2026, les contournements d'authentification MediaTek mt_wifi et Dropbear CVE-2026-146431. Le vérificateur ne sonde jamais un appareil ; les verdicts viennent des champs de marque, modèle, micrologiciel, pilote, version et bibliothèque que l'opérateur fournit.

Ce vérificateur est la porte d'entrée gratuite. La couverture de parc sous licence, avec des versions mises à jour et un triage sur un parc complet, est la couche payante qui se trouve derrière.

## Histoire

Le 12 décembre 2026, les failles MediaTek mt_wifi ont été divulguées sans coordination sur oss-security : contournements d'authentification WPA2 et WPA3, récupération passive de clé de session WPA3, injection de trames non authentifiée et déni de service avant authentification dans le pilote de point d'accès propriétaire livré dans les micrologiciels d'origine. Le même mois, Dropbear CVE-2026-146431 a mis les clés d'hôte ECDSA en danger par fuite temporelle de nonce dans libtomcrypt, les versions liées à une bibliothèque système non corrigée restant vulnérables sous un numéro de version corrigé. Le vérificateur a été construit en décembre 2026 pour répondre à l'exposition des deux cas à partir des seuls faits d'inventaire, en testant l'état de la bibliothèque liée plutôt que la chaîne de version. UNKNOWN ne compte jamais comme un succès.

# Vérification d'exposition des routeurs et appareils embarqués

Copyright (c) 2026 OVIA. Tous droits réservés.
Développé et détenu par OVIA. OVIA conserve tous les droits de licence.

Un seul balayage sur un inventaire d'appareils fourni par l'opérateur, couvrant deux divulgations de décembre 2026. L'outil ne sonde jamais un appareil ; les verdicts viennent des champs de marque, modèle, micrologiciel, pilote, version et bibliothèque que l'opérateur fournit.

## Exécution

```
python3 router_exposure_check.py --inventory devices.json
python3 router_exposure_check.py --inventory devices.csv --json
```

Codes de sortie : 1 lorsqu'un verdict d'appareil est EXPOSED ou STILL EXPOSED, 0 sinon, 2 en cas d'erreur d'usage ou de lecture.

## Partie (a) : MediaTek mt_wifi

Divulgué sans coordination sur oss-security, le 12 décembre 2026 (Mohammed al-Ramadany) : contournement d'authentification WPA2/WPA3 par deux voies, récupération passive de clé de session WPA3 (un LFSR de 32 bits ; la recherche de tous les états prend environ 10 secondes et donne la PMK d'une connexion WPA3 capturée), injection de trames non authentifiée, contournements PMF, et déni de service avant authentification. mt_wifi est le pilote de point d'accès propriétaire de MediaTek dans les micrologiciels d'origine de GL.iNet, ASUS, Xiaomi, TP-Link, Cudy et d'autres ; le pilote ouvert mt76 est une base de code différente. Dans les images de micrologiciel examinées par le chercheur, aucune ne corrige les problèmes centraux, et le remède imprimé dans la divulgation est OpenWrt sur mt76 plutôt que l'attente du micrologiciel du fournisseur.

Verdicts : **EXPOSED** (mt_wifi), **NOT AFFECTED VIA THIS DRIVER** (mt76), **UNKNOWN** (pilote non consigné ou hors de la paire).

## Partie (b) : Dropbear CVE-2026-146431

La signature ECDSA dans libtomcrypt fuit le temps du nonce sur le réseau ; assez de signatures recueillies récupèrent la clé privée (environ 1 300 à 2 000 connexions sur un appareil 32 bits avec une clé d'hôte P-256, selon le tableau CHANGES de Dropbear). CVSS 8.7 par le vecteur cité sur le suivi d'Ubuntu ; le NVD ne portait aucun score propre au moment de la vérification. Touché : Dropbear 2013.62 à 2026.94 signant avec des clés ECDSA ; Ed25519 et RSA ne sont pas touchés. Corrigé en 2026.95, la majorité du correctif se trouvant dans libtomcrypt : les versions liées à un libtomcrypt système non corrigé restent vulnérables sous un numéro de version corrigé, donc le vérificateur teste l'état de la bibliothèque liée, jamais la chaîne de version seule.

Verdicts : **EXPOSED** (avant 2026.95 avec ECDSA en jeu), **STILL EXPOSED** (2026.95 et plus sur un libtomcrypt système non corrigé), **PATCHED** (bibliothèque corrigée intégrée), **PATCHED-PER-DISTRO** (bibliothèque système consignée corrigée), **NOT AFFECTED VIA THIS PATH** (aucune clé ECDSA), **NOT PRESENT**, **UNKNOWN** (liaison ou version non consignée, jamais un succès).

## Limites

Les verdicts couvrent les appareils et les champs fournis. L'affirmation d'absence de correctif mt_wifi est limitée aux images de micrologiciel examinées par le chercheur. Aucune exploitation de CVE-2026-146431 n'est connue au dossier CVE.

## Licence

Licence : gratuit à exécuter et à lire. Toute personne peut télécharger, exécuter et lire cet outil, y compris au sein d'une entreprise, sans frais. La redistribution, la revente, l'hébergement en tant que service et l'intégration dans un produit payant requièrent une licence écrite d'OVIA. La couverture de parc sous licence, les versions mises à jour et le triage sur l'ensemble d'un parc sont payants. Copyright OVIA. Tous les autres droits réservés.
