# Dictionnaire de données — SentinelML

Le fichier `data/processed/dataset.csv` est généré automatiquement par `src/build_dataset.py` à partir des logs bruts centralisés (`data/raw_logs/web.log`, `data/raw_logs/ssh.log`) et des fenêtres d'attaques horodatées (`data/raw_logs/attack_windows.csv`).

Chaque ligne correspond à l'activité agrégée d'une **adresse IP source** sur une **fenêtre temporelle d'une minute (UTC)**.

| Variable | Type | Description | Rôle |
| :--- | :--- | :--- | :--- |
| `window_start` | datetime (UTC) | Début de la fenêtre d'agrégation d'une minute au format ISO-8601 (`YYYY-MM-DDTHH:MM:00Z`). | Index temporel |
| `src_ip` | string (IPv4) | Adresse IP source observée dans les logs (`172.28.0.50` = client normal, `172.28.0.40` = attaquant). | Identifiant (hors features ML) |
| `total_events` | int | Nombre total d'événements (Web + SSH) générés par `src_ip` durant la minute. | Feature |
| `web_requests` | int | Nombre de requêtes HTTP enregistrées par Nginx (`web.log`). | Feature |
| `web_4xx_count` | int | Nombre de réponses HTTP de code `4xx` (ex. `404 Not Found`), typiques des scans Web (Nikto). | Feature |
| `web_4xx_ratio` | float `[0, 1]` | Proportion d'erreurs `4xx` par rapport au total des requêtes Web (`web_4xx_count / web_requests`). | Feature |
| `web_unique_paths` | int | Nombre d'URLs/chemins distincts demandés durant la minute. | Feature |
| `web_bytes_total` | int | Volume total (en octets) renvoyé par le serveur Web sur la fenêtre. | Feature |
| `ssh_events` | int | Nombre total de lignes de logs générées par `sshd` (`ssh.log`) pour cette IP. | Feature |
| `ssh_failed_auth` | int | Nombre d'échecs d'authentification SSH (`Failed password`, `Invalid user`), indicateur de brute-force (Hydra). | Feature |
| `ssh_accepted_auth` | int | Nombre d'authentifications SSH réussies (`Accepted password` ou clé). | Feature |
| `ssh_preauth_closed` | int | Nombre de connexions SSH fermées avant authentification (`[preauth]`), fréquentes lors d'un scan (Nmap). | Feature |
| `label` | int (`0` ou `1`) | Étiquette binaire : `0` = trafic normal, `1` = fenêtre contenant au moins une attaque horodatée. | Cible (*target*) |
| `attack_type` | string | Catégorie détaillée (`normal`, `port_scan_nmap`, `ssh_bruteforce_hydra`, `web_scan_nikto`, ou combinaison avec `+` si deux attaques partagent la même minute). | Métadonnée d'analyse |

## Méthode d'étiquetage

Une ligne de log est étiquetée comme attaque si son IP source correspond à `source_ip` et si son horodatage UTC tombe dans l'intervalle `[start_utc - 1s, end_utc + 1s]` déclaré dans `attack_windows.csv`. Une fenêtre `(window_start, src_ip)` reçoit `label = 1` dès qu'elle contient au moins un événement d'attaque.