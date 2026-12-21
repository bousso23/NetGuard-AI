"""
NetGuard AI : application de détection d'intrusions réseau.

Lancement (depuis le dossier NetGuard-AI) :
    streamlit run app/app.py
"""
import io
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import streamlit as st

RACINE = Path(__file__).resolve().parent.parent
DOSSIER_MODELES = RACINE / "models"
FICHIER_DEMO = RACINE / "data" / "raw" / "KDDTest+.txt"

COLONNES_BRUTES = [
    "duration", "protocol_type", "service", "flag", "src_bytes", "dst_bytes", "land",
    "wrong_fragment", "urgent", "hot", "num_failed_logins", "logged_in", "num_compromised",
    "root_shell", "su_attempted", "num_root", "num_file_creations", "num_shells",
    "num_access_files", "num_outbound_cmds", "is_host_login", "is_guest_login", "count",
    "srv_count", "serror_rate", "srv_serror_rate", "rerror_rate", "srv_rerror_rate",
    "same_srv_rate", "diff_srv_rate", "srv_diff_host_rate", "dst_host_count",
    "dst_host_srv_count", "dst_host_same_srv_rate", "dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate", "dst_host_srv_diff_host_rate", "dst_host_serror_rate",
    "dst_host_srv_serror_rate", "dst_host_rerror_rate", "dst_host_srv_rerror_rate",
]
COLONNES_CATEGORIELLES = ["protocol_type", "service", "flag"]
COLONNES_AFFICHAGE = ["protocol_type", "service", "flag", "src_bytes", "dst_bytes"]


# ----------------------------------------------------------------------------
# Fonctions de traitement (identiques à la préparation faite dans les notebooks)
# ----------------------------------------------------------------------------
@st.cache_resource
def charger_ressources():
    """Charge le scaler, la liste des colonnes et les deux modèles."""
    return {
        "scaler": joblib.load(DOSSIER_MODELES / "scaler.pkl"),
        "colonnes": joblib.load(DOSSIER_MODELES / "columns.pkl"),
        "colonnes_num": joblib.load(DOSSIER_MODELES / "num_cols.pkl"),
        "modele_bin": joblib.load(DOSSIER_MODELES / "netguard_model.pkl"),
        "modele_multi": joblib.load(DOSSIER_MODELES / "netguard_model_multi.pkl"),
    }


def lire_donnees(contenu: bytes) -> pd.DataFrame:
    """Lit un fichier CSV ou TXT du jeu NSL-KDD, avec ou sans en-tête."""
    texte = contenu.decode("utf-8", errors="ignore")
    if not texte.strip():
        raise ValueError("Le fichier est vide.")
    premiere = texte.splitlines()[0]
    separateur = "\t" if premiere.count("\t") > premiere.count(",") else ","

    if "protocol_type" in premiere:
        df = pd.read_csv(io.StringIO(texte), sep=separateur)
    else:
        df = pd.read_csv(io.StringIO(texte), sep=separateur, header=None)
        n = df.shape[1]
        if n not in (41, 42, 43):
            raise ValueError(
                f"Le fichier contient {n} colonnes : il en faut 41 (variables), "
                "42 ou 43 (avec label, et éventuellement difficulty)."
            )
        df.columns = (COLONNES_BRUTES + ["label", "difficulty"])[:n]

    manquantes = [c for c in COLONNES_BRUTES if c not in df.columns]
    if manquantes:
        raise ValueError("Colonnes manquantes : " + ", ".join(manquantes[:5]) + " ...")
    return df


def categories_inconnues(df: pd.DataFrame, colonnes) -> list:
    """Valeurs catégorielles absentes de l'entraînement (elles seront ignorées)."""
    connues = set(colonnes)
    inconnues = []
    for c in COLONNES_CATEGORIELLES:
        for v in df[c].astype(str).unique():
            if f"{c}_{v}" not in connues:
                inconnues.append(f"{c}={v}")
    return inconnues


def preparer(df: pd.DataFrame, ressources: dict) -> pd.DataFrame:
    """Encodage one-hot puis normalisation, comme dans 02_preparation.ipynb."""
    colonnes_num = ressources["colonnes_num"]
    X = df[COLONNES_BRUTES].copy()
    for c in colonnes_num:
        X[c] = pd.to_numeric(X[c], errors="coerce")
    X[colonnes_num] = X[colonnes_num].fillna(0)
    X = pd.get_dummies(X, columns=COLONNES_CATEGORIELLES, dtype=int)
    X = X.reindex(columns=ressources["colonnes"], fill_value=0)
    X[colonnes_num] = ressources["scaler"].transform(X[colonnes_num])
    return X


def predire(df: pd.DataFrame, X: pd.DataFrame, ressources: dict) -> pd.DataFrame:
    """Prédit Normal / Attaque, puis la famille d'attaque."""
    modele_bin = ressources["modele_bin"]
    modele_multi = ressources["modele_multi"]

    pred_bin = np.asarray(modele_bin.predict(X))
    pred_multi = np.asarray(modele_multi.predict(X))

    type_attaque = np.where(
        pred_bin == 1,
        np.where(pred_multi == "Normal", "Indéterminé", pred_multi),
        "Normal",
    )

    resultat = pd.DataFrame({
        "Connexion": np.arange(1, len(df) + 1),
        "Statut": np.where(pred_bin == 1, "Attaque", "Normal"),
        "Type": type_attaque,
    })
    if hasattr(modele_bin, "predict_proba"):
        resultat["Probabilité d'attaque"] = modele_bin.predict_proba(X)[:, 1].round(3)
    for c in COLONNES_AFFICHAGE:
        resultat[c] = df[c].to_numpy()
    return resultat


# ----------------------------------------------------------------------------
# Interface
# ----------------------------------------------------------------------------
def main():
    st.set_page_config(page_title="NetGuard AI", page_icon="🛡️", layout="wide")

    st.title("NetGuard AI")
    st.caption("Système intelligent de détection d'intrusions réseau par Machine Learning")

    try:
        ressources = charger_ressources()
    except FileNotFoundError as erreur:
        st.error(
            "Fichiers de modèles introuvables. Exécute d'abord les notebooks "
            "02_preparation et 03_modeles.\n\n" + str(erreur)
        )
        st.stop()

    with st.sidebar:
        st.header("À propos")
        st.write(
            "Deux modèles sont utilisés :\n"
            "- **détection** : arbre de décision (normal ou attaque) ;\n"
            "- **classification** : Random Forest (Normal, DoS, Probe, R2L, U2R)."
        )
        st.header("Format attendu")
        st.write(
            "Un fichier CSV ou TXT au format NSL-KDD : 41 variables par connexion, "
            "avec ou sans en-tête, et éventuellement une colonne `label`."
        )
        st.info("Projet pédagogique : cet outil ne remplace pas un IDS en production.")

    st.subheader("1. Choisir les données")
    fichier = st.file_uploader("Importer un fichier de connexions réseau", type=["csv", "txt"])

    demo_disponible = FICHIER_DEMO.exists()
    if demo_disponible and st.button("Ou tester avec un échantillon de 500 connexions du jeu de test"):
        st.session_state["demo"] = True
    if fichier is not None:
        st.session_state["demo"] = False

    df = None
    try:
        if fichier is not None:
            df = lire_donnees(fichier.getvalue())
        elif st.session_state.get("demo") and demo_disponible:
            df = lire_donnees(FICHIER_DEMO.read_bytes())
            df = df.sample(n=min(500, len(df)), random_state=42).reset_index(drop=True)
    except ValueError as erreur:
        st.error(str(erreur))
        st.stop()

    if df is None:
        st.info("Importe un fichier, ou utilise l'échantillon de démonstration, pour lancer l'analyse.")
        st.stop()

    with st.spinner("Analyse en cours..."):
        inconnues = categories_inconnues(df, ressources["colonnes"])
        X = preparer(df, ressources)
        resultat = predire(df, X, ressources)

    if inconnues:
        st.warning(
            "Certaines valeurs n'existaient pas à l'entraînement et ont été ignorées : "
            + ", ".join(inconnues[:8])
        )

    st.subheader("2. Résultats")
    total = len(resultat)
    nb_attaques = int((resultat["Statut"] == "Attaque").sum())

    col1, col2, col3 = st.columns(3)
    col1.metric("Connexions analysées", f"{total:,}".replace(",", " "))
    col2.metric("Attaques détectées", f"{nb_attaques:,}".replace(",", " "))
    col3.metric("Part d'attaques", f"{100 * nb_attaques / total:.1f} %")

    if "label" in df.columns:
        reel = (df["label"].astype(str).str.lower() != "normal").to_numpy()
        predit = (resultat["Statut"] == "Attaque").to_numpy()
        exactitude = (reel == predit).mean()
        rappel = predit[reel].mean() if reel.any() else float("nan")
        st.caption(
            f"Comparaison avec la colonne label du fichier : "
            f"accuracy {100 * exactitude:.1f} %, recall {100 * rappel:.1f} %."
        )

    st.markdown("**Répartition par type de trafic**")
    st.bar_chart(resultat["Type"].value_counts())

    st.markdown("**Détail des connexions**")
    filtre = st.radio("Afficher", ["Toutes les connexions", "Attaques seulement"], horizontal=True)
    table = resultat if filtre == "Toutes les connexions" else resultat[resultat["Statut"] == "Attaque"]
    st.dataframe(table)

    st.download_button(
        "Télécharger les résultats (CSV)",
        data=resultat.to_csv(index=False).encode("utf-8"),
        file_name="resultats_netguard.csv",
        mime="text/csv",
    )


if __name__ == "__main__":
    main()
