# ModelSentinel

Analyse statique de dépôts de modèles Hugging Face publics, par BJB_SYS.
Tout s'exécute dans le navigateur du visiteur : aucun serveur, rien à installer.

- `index.html` : interface, export PDF et JSON.
- `worker.js` : charge Python (Pyodide, depuis jsDelivr) et télécharge le début des fichiers en parallèle.
- `browser.py` : lien entre le navigateur et le code d'analyse.
- `analyzer.py` : pickle (opcodes), safetensors (structure), Python (AST). Rien du dépôt analysé n'est exécuté.
- `deps.py` : dépendances déclarées comparées à OSV.dev. Seuls les noms et versions des paquets sont envoyés.
- `hub.py` : lecture à distance, uniquement des octets utiles.
- `config.py` : limites.

Essai local : `py -m http.server 5174 --bind 127.0.0.1`, puis http://localhost:5174. Tests : `py -m unittest`.

`PASS` veut dire « rien trouvé par ces contrôles », pas « modèle sûr ».
Non analysés : GGUF, ONNX, HDF5/Keras, archives, valeurs des tenseurs, dépendances indirectes.
Les failles ne sont vérifiées que pour les versions exactes (`==`).
Limite connue : un pickle de protocole 0 ou 1 renommé en fichier texte (`.json`, `.txt`…) n'est pas repéré.
