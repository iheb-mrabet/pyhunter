# PyHunter

PyHunter analyse des captures réseau et des journaux d’authentification hors ligne. Chaque alerte renvoie aux paquets ou aux lignes de journal qui l’ont déclenchée.

## Reproduire l’analyse

Depuis la racine du dépôt, avec Python 3.11 et un environnement virtuel actif, exécuter les commandes suivantes dans une copie neuve du projet.

```sh
python -m pip install -r requirements.txt
python -m scripts.generate_lab
python -m pyhunter --pcap data/lab.pcap --auth-log data/auth.log
```

Le générateur écrit des traces synthétiques dans `data/`. Cette analyse produit 33 événements et trois alertes. Ouvrir `reports/report.html` pour examiner les preuves ou exploiter `reports/report.json` dans un autre outil.

Pour inclure les échecs RDP, ajouter `--evtx chemin/vers/journal.evtx` à la commande d’analyse. Le [rapport technique](docs/rapport.pdf) décrit une exécution avec un fichier Windows supplémentaire, non inclus dans le dépôt. Elle compte 45 événements et quatre alertes.

## Interpréter les résultats

Les [règles YAML](config/rules.yaml) distinguent le seuil de la durée d’observation. Par exemple, SCAN-001 se déclenche dès qu’une source contacte dix ports distincts sur une même cible en moins de trente secondes. Un scan autorisé peut produire le même résultat. Il faut donc vérifier la source avant de conclure à un incident.

L’enrichissement réseau est désactivé par défaut. Consulter `python -m pyhunter --help` pour les options disponibles.
