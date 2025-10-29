# 🚀 RedisLeakDetector


**Développé par: Ayi NEDJIMI Consultants**

## 📋 Description

RedisLeakDetector est un outil de détection d'instances Redis exposées sans authentification. Il teste la connectivité, vérifie la présence d'authentification, et identifie les commandes dangereuses accessibles sans mot de passe.

Redis est une base de données en mémoire souvent utilisée comme cache ou message broker. Les instances mal configurées (sans `requirepass`) exposées sur Internet ou sur des réseaux non sécurisés constituent une vulnérabilité critique permettant :
- Lecture/modification de données sensibles
- Exécution de commandes système via modules malveillants
- Persistance de webshells via CONFIG SET
- Exfiltration de données

Cet outil utilise le protocole RESP (Redis Serialization Protocol) pour communiquer avec le serveur.


## 📌 Prérequis

- Windows 10/11 ou Windows Server 2016+
- Visual Studio 2019+ avec Build Tools (cl.exe)
- Accès réseau à l'instance Redis cible
- **AUTORISATION EXPLICITE** pour tester l'instance


## Compilation

### Option 1 : Utiliser le script batch
```batch
go.bat
```

### Option 2 : Ligne de commande manuelle
```batch
cl.exe /EHsc /W4 /std:c++17 /Fe:RedisLeakDetector.exe RedisLeakDetector.cpp /link ws2_32.lib comctl32.lib user32.lib gdi32.lib
```


## 🚀 Utilisation

1. Lancer l'exécutable `RedisLeakDetector.exe`
2. Entrer la cible au format `IP:Port` (par défaut : `127.0.0.1:6379`)
3. Cliquer sur **Scanner**
4. Analyser les résultats dans la liste
5. Optionnel : Exporter les résultats en CSV


## Interface

### Champ de saisie
- **Cible (IP:Port)** : Adresse de l'instance Redis (ex: 192.168.1.50:6379)

### Boutons
- **Scanner** : Lance le test de l'instance Redis
- **Exporter CSV** : Exporte les résultats au format CSV UTF-8 avec BOM

### Liste des résultats
Colonnes affichées :
- **IP:Port** : Adresse de l'instance testée
- **Version** : Version de Redis détectée via INFO
- **Auth** : État de l'authentification
  - `Pas d'AUTH` : VULNÉRABLE (pas d'authentification requise)
  - `AUTH requise` : Sécurisé (authentification nécessaire)
  - `Connecté` : Connexion établie
  - `Échec de connexion` : Impossible de se connecter
- **Commandes Dangereuses** : Commandes accessibles sans authentification
  - `CONFIG accessible` : CONFIG GET/SET disponibles (critique)
  - `N/A` : Non testé ou non accessible
- **Notes** : Informations supplémentaires sur la vulnérabilité

### Barre de statut
Affiche l'état actuel du scan et le nombre d'instances testées.


## Commandes Redis testées

L'outil teste les commandes suivantes via le protocole RESP :

### 1. INFO
Format RESP : `*1\r\n$4\r\nINFO\r\n`

Objectif : Récupérer les informations du serveur, notamment la version Redis.

Réponse attendue (si pas d'auth) : Bloc de texte contenant `redis_version:x.x.x`

Réponse si auth requise : `-NOAUTH Authentication required.\r\n`

### 2. CONFIG GET requirepass
Format RESP : `*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$11\r\nrequirepass\r\n`

Objectif : Vérifier si un mot de passe est configuré.

Réponse si vide (VULNÉRABLE) : `*2\r\n$11\r\nrequirepass\r\n$0\r\n\r\n` (bulk string vide)

Réponse si configuré : `*2\r\n$11\r\nrequirepass\r\n$N\r\n<password>\r\n`

### 3. CONFIG GET dir
Format RESP : `*3\r\n$6\r\nCONFIG\r\n$3\r\nGET\r\n$3\r\ndir\r\n`

Objectif : Récupérer le répertoire de travail (permet d'identifier le risque d'écriture arbitraire).

**IMPORTANT** : Cet outil NE MODIFIE PAS la configuration. Il teste uniquement l'accessibilité de la commande CONFIG GET, PAS CONFIG SET.

Réponse attendue : `*2\r\n$3\r\ndir\r\n$N\r\n<path>\r\n`


## Protocole RESP (Redis Serialization Protocol)

Redis utilise le protocole RESP pour encoder les commandes et réponses.

### Types de données RESP
- **Simple String** : `+OK\r\n`
- **Error** : `-ERR message\r\n`
- **Integer** : `:1000\r\n`
- **Bulk String** : `$6\r\nfoobar\r\n` (longueur puis données)
- **Array** : `*3\r\n$3\r\nSET\r\n$3\r\nkey\r\n$5\r\nvalue\r\n`

### Exemple de commande INFO
Envoi : `*1\r\n$4\r\nINFO\r\n`
- `*1` : Array de 1 élément
- `$4` : Bulk string de 4 caractères
- `INFO` : La commande
- `\r\n` : Terminateurs CRLF


## Environnement LAB-CONTROLLED

**AVERTISSEMENT CRITIQUE** : Cet outil est exclusivement destiné à un usage dans des environnements de laboratoire contrôlés.

### Utilisations légitimes
- Audit de sécurité autorisé sur vos propres serveurs Redis
- Tests de conformité en environnement de développement
- Recherche académique en sécurité des bases de données
- Formation en cybersécurité

### INTERDICTIONS STRICTES
- Scanner des serveurs Redis sans autorisation écrite explicite
- Exécuter des commandes modifiant la configuration (CONFIG SET, FLUSHALL, etc.)
- Exfiltrer des données depuis des instances non autorisées
- Utiliser dans un cadre d'attaque ou de pentest non autorisé


## Logs

Les logs sont enregistrés dans :
```
%TEMP%\WinTools_RedisLeakDetector_log.txt
```

Les logs contiennent :
- Horodatage de chaque opération
- Tentatives de connexion
- État d'authentification détecté
- Erreurs de connexion
- Opérations d'export


## Limitations

- Teste uniquement une cible à la fois (pas de scan de plage)
- Timeout de 3 secondes par connexion
- Ne supporte que Redis v5/v6/v7 (protocole RESP2)
- Parsing RESP simplifié (supporte Simple String, Error, Bulk String)
- N'exécute JAMAIS de commandes de modification (CONFIG SET, FLUSHALL, etc.)
- Ne teste pas les modules Redis (RedisJSON, RediSearch, etc.)
- Ne teste pas l'authentification ACL (Redis 6+)


## Interprétation des résultats

### Résultats critiques

**Auth = "Pas d'AUTH"** : VULNÉRABILITÉ CRITIQUE
- Instance accessible sans authentification
- Toutes les commandes sont potentiellement exécutables
- Données lisibles/modifiables par quiconque peut se connecter
- **ACTION IMMÉDIATE** : Configurer `requirepass` ou utiliser ACL

**DangerousCommands = "CONFIG accessible"** : RISQUE ÉLEVÉ
- La commande CONFIG GET/SET est accessible
- Permet potentiellement :
  - Modification de `dir` et `dbfilename` pour écriture arbitraire
  - Activation de modules malveillants
  - Modification de `requirepass` à vide
- **ACTION IMMÉDIATE** : Désactiver CONFIG via `rename-command CONFIG ""`

**Notes contient "requirepass vide"** : VULNÉRABILITÉ CRITIQUE
- Confirmation que `requirepass` n'est pas configuré
- Équivalent à un serveur sans mot de passe
- **ACTION IMMÉDIATE** : Configurer un mot de passe fort

### Résultats sains

**Auth = "AUTH requise"** : Bon signe
- Authentification obligatoire pour exécuter des commandes
- Continue de vérifier la force du mot de passe

**Auth = "Échec de connexion"** : Normal si l'instance n'existe pas
- Timeout ou connexion refusée
- Peut indiquer un firewall (bon pour la sécurité)


## 🔒 Sécurité et Éthique

### Responsabilités de l'utilisateur

1. **Autorisation** : Obtenir une autorisation écrite avant tout scan
2. **Lecture seule** : NE JAMAIS exécuter de commandes de modification
3. **Confidentialité** : Ne pas divulguer les vulnérabilités découvertes publiquement
4. **Reporting** : Communiquer les résultats de manière responsable
5. **Légalité** : Respecter toutes les lois locales et internationales

### Bonnes pratiques de sécurisation Redis

1. **Authentification** :
   - Configurer `requirepass` avec un mot de passe fort (64+ caractères)
   - Utiliser ACL pour des permissions granulaires (Redis 6+)

2. **Réseau** :
   - Bind uniquement sur localhost (`bind 127.0.0.1`) si possible
   - Utiliser un firewall pour restreindre l'accès (IP whitelisting)
   - Éviter d'exposer Redis sur Internet

3. **Commandes dangereuses** :
   - Désactiver CONFIG : `rename-command CONFIG ""`
   - Désactiver FLUSHALL/FLUSHDB si non utilisé
   - Désactiver EVAL/EVALSHA si scripts Lua non nécessaires

4. **Chiffrement** :
   - Utiliser TLS pour les connexions (Redis 6+)
   - Chiffrer les données au repos si nécessaire

5. **Monitoring** :
   - Activer les logs Redis (`logfile /var/log/redis/redis.log`)
   - Surveiller les commandes suspectes via `MONITOR` (en dev uniquement)
   - Utiliser `slowlog` pour détecter les commandes lentes

### Clause de non-responsabilité

L'auteur (Ayi NEDJIMI Consultants) et les contributeurs de cet outil déclinent toute responsabilité concernant :
- Les dommages directs ou indirects résultant de l'utilisation de cet outil
- Les utilisations illégales ou non éthiques
- Les pertes de données ou interruptions de service
- Les actions malveillantes effectuées après la découverte de vulnérabilités

**L'utilisateur assume l'entière responsabilité légale et éthique de l'utilisation de ce logiciel.**


## Support

Pour toute question ou problème :
- Consulter les logs dans %TEMP%\WinTools_RedisLeakDetector_log.txt
- Vérifier la connectivité réseau (ping, telnet)
- S'assurer que le port Redis est ouvert (par défaut 6379)
- Vérifier les timeouts si l'instance est distante


## 📄 Licence

Cet outil est fourni "TEL QUEL", sans garantie d'aucune sorte.

**Usage éducatif et professionnel uniquement dans des environnements autorisés.**

- --

**Ayi NEDJIMI Consultants - 2025**


- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

- --

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>

---

<div align="center">

**⭐ Si ce projet vous plaît, n'oubliez pas de lui donner une étoile ! ⭐**

</div>