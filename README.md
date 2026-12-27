# ModelSentinel

Analyse statique de dépôts de modèles Hugging Face publics. Python 3.12, aucune dépendance.

    py server.py

Puis ouvrir http://localhost:5174. Tests : `py -m unittest`.

- `analyzer.py` : pickle (opcodes), safetensors (structure), Python (AST). Rien n'est jamais exécuté.
- `deps.py` : dépendances déclarées (`requirements*.txt`, `pyproject.toml`) comparées à OSV.dev. Seuls les noms et versions des paquets sont envoyés.
- `hub.py` : lecture à distance, uniquement des octets utiles.
- `index.html` : interface, export PDF et JSON (créés dans le navigateur).
- `server.py` : serveur. En local, accessible depuis ce PC seulement.
- `config.py` : limites, plus basses en mode public.
- `render.yaml` : déploiement sur Render (offre gratuite). Le mode public s'active tout seul.

`PASS` veut dire « rien trouvé par ces contrôles », pas « modèle sûr ».
Non analysés : GGUF, ONNX, HDF5/Keras, archives, valeurs des tenseurs, dépendances indirectes.
Les failles ne sont vérifiées que pour les versions exactes (`==`).
Limite connue : un pickle de protocole 0 ou 1 renommé en fichier texte (`.json`, `.txt`…) n'est pas repéré.

## Mise en ligne sur Render (gratuit)

1. Envoyer le contenu de ce dossier dans un dépôt GitHub (`render.yaml` à la racine).
2. Sur render.com : New > Blueprint, choisir le dépôt, valider.
3. Ouvrir l'adresse en `.onrender.com`.

Limites publiques : un scan à la fois, 10 par heure et par visiteur, 60 par heure au total, 90 s par scan.
