# NetGuard AI : système intelligent de détection d'intrusions réseau

Projet de détection d'intrusions réseau par Machine Learning (IDS, *Intrusion Detection System*). Le système distingue le trafic normal du trafic malveillant, puis classe les attaques par famille, et propose une application web pour analyser de nouvelles connexions.

**Auteur** : MAME DIARRA BAKHOUM

**Formation / cours** : Réseaux et Systèmes Informatique

**Date** : décembre 2026

---

## 1. Problématique

Comment détecter automatiquement les activités malveillantes dans le trafic réseau à l'aide du Machine Learning ?

Deux tâches sont traitées :

1. **Classification binaire** : une connexion est-elle normale ou une attaque ?
2. **Classification multi-classe** : à quelle famille appartient-elle (Normal, DoS, Probe, R2L, U2R) ?

| Famille | Description |
|---|---|
| **DoS** | Déni de service : saturation d'une machine ou d'un service (ex. `neptune`, `smurf`) |
| **Probe** | Reconnaissance et balayage de ports (ex. `nmap`, `portsweep`, `satan`) |
| **R2L** | Accès non autorisé depuis une machine distante (ex. `guess_passwd`, `warezclient`) |
| **U2R** | Élévation de privilèges vers l'administrateur (ex. `buffer_overflow`, `rootkit`) |

---

## 2. Données

Jeu de données **NSL-KDD**, version améliorée de KDD'99 (sans doublons), très utilisée pour évaluer les systèmes de détection d'intrusions.

- **Source utilisée** : copie sur Zenodo, <https://zenodo.org/records/17424143> (licence CC-BY 4.0)
- **Référence** : M. Tavallaee, E. Bagheri, W. Lu, A. Ghorbani, *A Detailed Analysis of the KDD CUP 99 Data Set*, CISDA 2009.
- **Entraînement** (`KDDTrain+.txt`) : 125 973 connexions, 41 variables, aucun doublon ni valeur manquante.
- **Test** (`KDDTest+.txt`) : 22 544 connexions, 41 variables, label binaire (Normal ou Attack).
- Trois variables catégorielles : `protocol_type`, `service`, `flag`.

| Famille | Connexions (entraînement) |
|---|---|
| Normal | 67 343 (53,5 %) |
| DoS | 45 927 (36,5 %) |
| Probe | 11 656 (9,3 %) |
| R2L | 995 (0,8 %) |
| U2R | 52 (0,04 %) |

Le jeu de test contient 9 711 connexions normales et 12 833 attaques.

![Répartition du trafic](reports/figures/repartition_normal_attaque.png)
![Types de trafic](reports/figures/types_attaques.png)

---

## 3. Structure du projet

```
NetGuard-AI/
├── app/
│   └── app.py                  # Application Streamlit
├── data/
│   ├── raw/                    # KDDTrain+.txt, KDDTest+.txt
│   └── processed/              # Données préparées (non versionnées)
├── models/                     # Modèles et objets de prétraitement
│   ├── netguard_model.pkl          # Détection binaire (arbre de décision)
│   ├── netguard_model_multi.pkl    # Classification des familles (Random Forest)
│   ├── scaler.pkl                  # StandardScaler ajusté sur l'entraînement
│   ├── columns.pkl                 # Colonnes attendues après encodage
│   └── num_cols.pkl                # Colonnes numériques à normaliser
├── notebooks/
│   ├── 01_exploration.ipynb
│   ├── 02_preparation.ipynb
│   └── 03_modeles.ipynb
├── reports/
│   ├── figures/                # Graphiques produits par les notebooks
│   └── resultats_*.csv         # Tableaux de résultats
└── requirements.txt
```

---

## 4. Méthode

### 4.1 Exploration (`01_exploration.ipynb`)
Dimensions, types, valeurs manquantes, doublons, répartition normal et attaque, types d'attaques, rôle du protocole.

### 4.2 Préparation (`02_preparation.ipynb`)
- Création des cibles : `is_attack` (binaire) et `famille` (cinq classes).
- Suppression de `difficulty`, `label`, `famille` et `is_attack` des variables explicatives, pour éviter toute fuite d'information.
- Encodage **one-hot** de `protocol_type`, `service` et `flag` (41 variables, puis 122 colonnes).
- Alignement des colonnes du test sur celles de l'entraînement.
- Normalisation par **StandardScaler**, ajusté uniquement sur l'entraînement.

### 4.3 Modélisation (`03_modeles.ipynb`)
Trois modèles sont comparés pour chaque tâche : **régression logistique**, **arbre de décision** et **Random Forest** (100 arbres).

- **Binaire** : entraînement sur le jeu d'entraînement, évaluation sur le jeu de test officiel.
- **Multi-classe** : le fichier de test ne contient pas les familles. Le jeu d'entraînement est séparé en 80 % (apprentissage) et 20 % (validation), avec la même proportion de chaque famille (`stratify`) et `class_weight="balanced"` pour les familles rares.

---

## 5. Résultats

### 5.1 Détection binaire (jeu de test officiel)

| Modèle | Accuracy | Precision | Recall | F1 |
|---|---|---|---|---|
| Régression logistique | 0,7519 | 0,9171 | 0,6203 | 0,7400 |
| **Arbre de décision** | **0,7854** | 0,9648 | **0,6467** | **0,7743** |
| Random Forest | 0,7645 | **0,9670** | 0,6071 | 0,7459 |

**Modèle retenu : l'arbre de décision.** Il obtient le meilleur recall et le meilleur F1, ce qui compte en détection d'intrusion, où une attaque manquée coûte plus cher qu'une fausse alerte. Il est aussi simple à interpréter et très rapide. Les écarts entre les trois modèles restent modestes.

| Modèle | Attaques manquées | Fausses alarmes |
|---|---|---|
| Régression logistique | 4 873 | 720 |
| Arbre de décision | 4 534 | 303 |
| Random Forest | 5 042 | 266 |

![Comparaison des modèles](reports/figures/comparaison_modeles_binaire.png)
![Matrices de confusion](reports/figures/matrices_confusion_binaire.png)

Variables les plus importantes (Random Forest) : `src_bytes`, `dst_bytes`, `flag_SF`, puis plusieurs taux de connexions vers un même service (`dst_host_same_srv_rate`, `same_srv_rate`...).

![Importance des variables](reports/figures/importance_variables.png)

### 5.2 Classification des familles (validation, 20 % de l'entraînement)

Modèle retenu : **Random Forest**. Part des connexions de chaque famille correctement classées sur la validation :

| Famille | Normal | DoS | Probe | R2L | U2R |
|---|---|---|---|---|---|
| Part correctement classée | 1,00 | 1,00 | 1,00 | 0,97 | 0,90 |

Le tableau complet des métriques figure dans `reports/resultats_multiclasse.csv`.

![Matrice de confusion multi-classe](reports/figures/matrice_confusion_multi.png)

---

## 6. Limites

- **Écart entre validation et test.** La validation du modèle multi-classe est quasi parfaite parce qu'elle provient du même jeu que l'entraînement. Le test officiel est plus difficile : il contient des attaques absentes de l'entraînement, d'où un recall binaire d'environ 65 %. D'après les statistiques publiées du NSL-KDD, il comporte en particulier de nombreuses connexions R2L et U2R, deux familles rares à l'entraînement. Cette explication est probable, mais elle n'a pas été vérifiée sur ce fichier, dont le label est binaire.
- **Familles rares.** U2R n'a que 52 exemples d'entraînement et 10 en validation : le score de 0,90 repose sur très peu de cas.
- **Pas de test multi-classe officiel.** La version du fichier de test utilisée ne contient pas les noms d'attaques.
- **Anomalie dans le fichier de test.** 306 connexions (1,4 %) ont la valeur `Attack4` dans la colonne `service`, valeur absente de l'entraînement et du jeu d'origine. Elles sont traitées comme un service inconnu, sans effet notable sur les scores.
- **Données anciennes.** Le NSL-KDD est dérivé de trafic de 1998 : il ne prouve pas l'efficacité sur un réseau actuel.
- **Probabilités de l'arbre.** L'arbre de décision n'étant pas limité en profondeur, ses probabilités valent 0 ou 1.
- **Usage pédagogique.** Cet outil ne remplace pas un IDS en production.

### Pistes d'amélioration
- Régler le seuil de décision pour augmenter le recall (sur un jeu de validation, pas sur le test).
- Limiter la profondeur de l'arbre ou ajuster les hyperparamètres par validation croisée.
- Tester d'autres jeux de données plus récents (UNSW-NB15, CIC-IDS2017).
- Capturer du trafic réel (Wireshark) et en extraire les variables du NSL-KDD.

---

## 7. Installation et utilisation

### 7.1 Récupérer le projet

```bash
git clone https://github.com/bousso23/NetGuard-AI.git
cd NetGuard-AI
```

### 7.2 Créer l'environnement

```bash
conda create -n netguard-ai python=3.11
conda activate netguard-ai
pip install pandas numpy scikit-learn matplotlib seaborn jupyterlab joblib streamlit
```

Le fichier `requirements.txt` donne les versions utilisées pendant le développement.

### 7.3 Lancer l'application

Les modèles sont déjà dans le dépôt, il n'est donc pas nécessaire de relancer les notebooks.

```bash
streamlit run app/app.py
```

L'application s'ouvre sur <http://localhost:8501>. Elle permet :
- d'importer un fichier CSV ou TXT au format NSL-KDD (41 variables, avec ou sans en-tête, avec ou sans label) ;
- ou d'analyser un échantillon de 500 connexions du jeu de test, avec le bouton de démonstration ;
- de voir le nombre d'attaques détectées, leur type, un graphique de répartition et le détail de chaque connexion ;
- de télécharger les résultats en CSV.

Quand le fichier contient un label, l'application affiche aussi l'accuracy et le recall obtenus.

### 7.4 Rejouer les notebooks

Dans `notebooks/`, exécuter dans l'ordre :

```bash
jupyter lab
```

1. `01_exploration.ipynb`
2. `02_preparation.ipynb` (crée `data/processed/` et les objets de prétraitement)
3. `03_modeles.ipynb` (entraîne et sauvegarde les modèles)

---

## 8. Technologies

Python, pandas, NumPy, scikit-learn, matplotlib, seaborn, joblib, JupyterLab, Streamlit, Git et GitHub.
