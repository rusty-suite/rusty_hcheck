# Changelog

Toutes les modifications notables de ce projet sont documentées ici.

Le format suit [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/)
et le projet respecte le [Versionnage sémantique](https://semver.org/lang/fr/) :
`MAJEUR.MINEUR.CORRECTIF`, tags Git `vX.Y.Z` identiques à la version de `Cargo.toml`.

## [Non publié]

## [0.8.1] - 2026-12-14

### Modifié
- Kit Rusty Suite v0.26.0.

## [0.8.0] - 2026-12-06

### Ajouté
- Signature numérique des programmes Windows (.exe, .dll…) : signataire, autorité, validité du certificat, horodatage, numéro de série et empreintes du certificat. Le contenu est comparé à celui qui a été signé (fichier modifié repéré, sous Windows comme sous Linux) ; sous Windows, l'avis du système s'ajoute (autorité reconnue, certificat révoqué ou banni).

## [0.7.1] - 2026-12-04

### Modifié
- Kit Rusty Suite v0.14.0 : la mise à jour automatique sous Linux installe le paquet .deb publié (le binaire brut n'est plus publié).

### Corrigé
- Linux : le logo du programme s'affiche dans le dock et la barre des tâches (identifiant d'application = lanceur du paquet .deb).

## [0.7.0] - 2026-12-02

### Ajouté
- Fichier d'empreintes mal nommé détecté par son contenu : dans le dossier du fichier à vérifier, les fichiers .txt ou sans extension (souvent téléchargés à côté) dont le contenu est une liste d'empreintes sont proposés ; celui qui nomme le fichier passe en premier.
- Fichier d'empreinte d'une seule valeur (sans nom de fichier) reconnu.

### Modifié
- Kit de la suite v0.9.0 : une mise à jour non signée par Rusty Suite est refusée.
- Tests : 6 nouveaux tests de détection et de lecture des fichiers d'empreintes.

### Corrigé
- Algorithme d'un fichier sans extension (`SHA256SUMS`, `MD5SUMS`…) : il est de nouveau déduit de son nom.

## [0.6.4] - 2026-12-01

### Modifié
- Kit de la suite v0.7.3 : après une mise à jour, l'ancienne version n'est restaurée qu'après trois démarrages sans fonctionnement normal (une relance rapide, par exemple en administrateur, n'est plus prise pour un échec) ; un fichier de langue illisible est signalé au lieu d'être ignoré.
- Binaire Windows signé numériquement (certificat de signature de code Certum, horodaté).

## [0.6.3] - 2026-11-30

### Modifié
- Recherche des mises à jour à chaque démarrage (et non plus une fois par jour) : une nouvelle version est proposée dès le lancement suivant (kit rusty_kit v0.7.0).

## [0.6.2] - 2026-11-30

### Modifié
- Mise à jour : animation de travail pendant le téléchargement et l'installation, fenêtre maintenue ouverte (kit rusty_kit v0.6.0).

## [0.6.1] - 2026-11-30

### Corrigé
- Kit rusty_kit v0.5.1 : un fichier de réglages illisible est sauvegardé avant d'être remplacé.

## [0.6.0] - 2026-11-29

### Modifié
- Kit Rusty Suite mis à jour en v0.5.0.
- Vérification des mises à jour sans API GitHub, au plus une fois par 24 h, avec un bouton « Vérifier maintenant » dans les Paramètres.

### Corrigé
- Le statut final des chargements (vérification de plusieurs fichiers) reste visible 1 s avant l'écran des résultats.

## [0.5.1] - 2026-11-29

### Modifié
- Nouvelle icône de l'application (fenêtre et exécutable Windows, `icon.ico` généré par `build.rs` depuis `assets/img/logo-app-*.png`).
- Kit Rusty Suite mis à jour en v0.4.0.
- Anciens fichiers `assets/hash-checker-logo.*` supprimés.

### Corrigé
- Après une mise à jour, la nouvelle version se relance correctement (rusty_kit v0.4.0).

## [0.5.0] - 2026-11-29

### Modifié

- Renommage de l'application : Hash Checker (`hash_checker`) devient **Rusty HCheck** (`rusty_hcheck`).
- Nouveaux noms de fichiers de téléchargement : `rusty_hcheck.exe` (Windows) et `rusty_hcheck-linux-x86_64` (Linux) ; le dépôt devient `rusty-suite/rusty_hcheck` (les anciennes URL sont redirigées par GitHub).
- Le dossier de données portable `hash_checker-data` est renommé automatiquement en `rusty_hcheck-data` au premier lancement : profils, réglages et langues sont conservés.

## [0.4.2] - 2026-11-29

### Corrigé
- Kit rusty_kit v0.3.4 : le champ chemin ne bloque plus la sélection des autres champs.

### Modifié
- Kit rusty_kit mis à jour en v0.3.4 :
  en-tête, boutons Langue et Paramètres, et À propos (dans les Paramètres) selon la charte.

## [0.4.1] - 2026-11-28

### Corrigé
- Fenêtre trop haute sur un écran 1080p à 150 % : elle s'ouvre centrée, 560 pt de haut,
  au-dessus de la barre des tâches.

## [0.4.0] - 2026-11-28

### Ajouté
- Nouvelle interface conforme à la charte Rusty Suite (thème sombre, polices Inter et
  JetBrains Mono, logo animé, navigation clavier Alt+1 à Alt+5, F6, F1).
- Mise à jour automatique avec contrôle SHA-256 et retour à la version précédente si la
  nouvelle ne démarre pas.
- Journal de l'application avec rotation, ouvrable depuis les paramètres.
- Programme portable : langues, réglages et journal dans `hash_checker-data` à côté de
  l'exécutable.

### Modifié
- Source du hash choisie par un slider 3 positions ; résultats avec valeurs copiables.
- Menu contextuel activé ou désactivé par des sliders dans les paramètres.
- Langues gérées par la bibliothèque commune de la suite (rusty_kit) : packs mis à jour
  depuis GitHub seulement s'ils sont aussi récents que le programme.

### Corrigé
- `hash_checker <fichier> --hash …` ouvrait l'interface au lieu du mode terminal.

### Supprimé
- Ancienne fenêtre de langue, téléchargement via curl et communication inter-processus
  maison (remplacés par rusty_kit).

## [0.3.0] - 2026-11-28

### Modifié
- Licence : GNU GPL v3 ou ultérieure (`GPL-3.0-or-later`) à la place de PolyForm Noncommercial 1.0.0. Le programme devient un logiciel libre, utilisable par tous.

## [0.2.1] - 2026-11-27

### Corrigé
- La fenêtre « À propos » affichait la licence MIT : elle affiche désormais PolyForm Noncommercial 1.0.0,
  lue depuis `Cargo.toml` (qui la déclare maintenant).

## [0.2.0] - 2026-11-26

### Ajouté
- Ligne de commande traduite : aide (`--help`) et messages dans la langue active.
- Tests garantissant que toutes les langues ont les mêmes clés et que chaque clé utilisée existe.
- Binaire Linux x86_64 publié avec la release.

### Modifié
- Messages d'erreur de vérification traduits à l'affichage (ils suivent un changement de langue).
- Le libellé du menu contextuel (Windows, KDE, Thunar, Nautilus) suit la langue active.
- Un fichier de langue local incomplet est complété par sa version intégrée, puis par l'anglais.

### Corrigé
- La fenêtre de choix de langue affichait « Language / Langue » et des libellés anglais fixes.
- Plusieurs messages d'erreur restaient en français quelle que soit la langue.
- La désinstallation Nautilus retrouve le script quelle que soit la langue d'installation.

### Supprimé
- Code inutilisé (ancien constructeur, variante de source non utilisée).

## [0.1.0] - 2026-04-23

Première pré-release publique (tag historique `Win_&_Linux`).

[Non publié]: https://github.com/rusty-suite/hash_checker/compare/v0.4.0...HEAD
[0.4.0]: https://github.com/rusty-suite/hash_checker/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/rusty-suite/hash_checker/compare/v0.2.1...v0.3.0
[0.2.1]: https://github.com/rusty-suite/hash_checker/compare/v0.2.0...v0.2.1
[0.2.0]: https://github.com/rusty-suite/hash_checker/compare/Win_%26_Linux...v0.2.0
[0.1.0]: https://github.com/rusty-suite/hash_checker/releases/tag/Win_%26_Linux
