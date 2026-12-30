import sqlite3
import os

# En production, définissez la variable d'environnement DB_PATH pour pointer vers
# le disque persistant Render (ex. /var/data/transports_blondel.db) — sans cette
# variable, la base est stockée à côté du code, sur un disque effacé à chaque déploiement.
DB_PATH = os.environ.get('DB_PATH', os.path.join(os.path.dirname(__file__), 'transports_blondel.db'))
SCHEMA_PATH = os.path.join(os.path.dirname(__file__), 'schema.sql')


def get_connection():
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute('PRAGMA foreign_keys = ON')
    return conn


def init_db():
    """Crée les tables si elles n'existent pas encore, et migre les bases déjà existantes
    (ajout de colonnes sans jamais perdre les données déjà en place)."""
    conn = get_connection()
    with open(SCHEMA_PATH, 'r', encoding='utf-8') as f:
        conn.executescript(f.read())
    conn.commit()
    _migrer_vehicule_attitre(conn)
    _migrer_note_facturation(conn)
    _migrer_documents_remorques(conn)
    _migrer_montants_facturation(conn)
    _migrer_dsn_montant(conn)
    _migrer_achats_tva(conn)
    _migrer_plein_paiement(conn)
    _migrer_email_utilisateur(conn)
    _migrer_tracteur_actif(conn)
    conn.close()


def _migrer_achats_tva(conn):
    """Ajoute aux achats le type d'achat (catégorie) et le taux de TVA qui en découle."""
    colonnes = {row['name'] for row in conn.execute("PRAGMA table_info(achats)").fetchall()}
    if 'categorie' not in colonnes:
        conn.execute('ALTER TABLE achats ADD COLUMN categorie TEXT')
    if 'taux_tva' not in colonnes:
        conn.execute('ALTER TABLE achats ADD COLUMN taux_tva REAL')
    conn.commit()


def _migrer_dsn_montant(conn):
    """Ajoute à la DSN mensuelle le montant total des cotisations et prélèvements à payer."""
    colonnes = {row['name'] for row in conn.execute("PRAGMA table_info(dsn_mensuelles)").fetchall()}
    if colonnes and 'montant' not in colonnes:
        conn.execute('ALTER TABLE dsn_mensuelles ADD COLUMN montant REAL')
        conn.commit()


def _migrer_montants_facturation(conn):
    """Ajoute à la facturation le montant TTC et le taux de TVA de chaque ligne (partie Gestion)."""
    colonnes = {row['name'] for row in conn.execute("PRAGMA table_info(facturation)").fetchall()}
    if 'montant_ttc' not in colonnes:
        conn.execute('ALTER TABLE facturation ADD COLUMN montant_ttc REAL')
    if 'taux_tva' not in colonnes:
        conn.execute('ALTER TABLE facturation ADD COLUMN taux_tva REAL NOT NULL DEFAULT 20')
    if 'facture_groupee_id' not in colonnes:
        conn.execute('ALTER TABLE facturation ADD COLUMN facture_groupee_id INTEGER')
    if 'montant_ht' not in colonnes:
        # Les montants de la facturation sont désormais saisis en HT : les montants déjà entrés
        # (jusqu'ici en TTC) sont convertis une seule fois, au centime, pour ne rien perdre.
        conn.execute('ALTER TABLE facturation ADD COLUMN montant_ht REAL')
        conn.execute('''UPDATE facturation SET montant_ht = ROUND(montant_ttc / (1 + taux_tva / 100.0), 2)
                        WHERE montant_ttc IS NOT NULL''')
    conn.commit()


def _migrer_documents_remorques(conn):
    """Ajoute aux remorques les mêmes colonnes de documents que les tracteurs (assurance,
    extincteur, chronotachygraphe, tachylimiteur) — absentes jusqu'ici, ce qui faisait que ces
    dates semblaient s'enregistrer dans l'interface mais disparaissaient à chaque reconnexion,
    faute d'un endroit où les sauvegarder réellement en base."""
    colonnes = {row['name'] for row in conn.execute("PRAGMA table_info(remorques)").fetchall()}
    for champ in ('date_assurance', 'date_extincteur', 'date_chronotachygraphe', 'date_tachylimiteur'):
        if champ not in colonnes:
            conn.execute(f'ALTER TABLE remorques ADD COLUMN {champ} TEXT')
    conn.commit()


def _migrer_note_facturation(conn):
    """Ajoute la colonne note à la table facturation si elle n'existe pas encore."""
    colonnes = {row['name'] for row in conn.execute("PRAGMA table_info(facturation)").fetchall()}
    if 'note' not in colonnes:
        conn.execute('ALTER TABLE facturation ADD COLUMN note TEXT')
        conn.commit()


def _migrer_vehicule_attitre(conn):
    """Ajoute les colonnes de véhicule ATTITRÉ (permanent) si elles n'existent pas encore sur
    une base déjà en production, et reprend l'attribution actuelle comme valeur de départ —
    aucun chauffeur ne perd son véhicule du jour au lendemain à cause de cette migration."""
    colonnes = {row['name'] for row in conn.execute("PRAGMA table_info(chauffeurs)").fetchall()}
    if 'tracteur_attitre_id' not in colonnes:
        conn.execute('ALTER TABLE chauffeurs ADD COLUMN tracteur_attitre_id INTEGER REFERENCES tracteurs(id) ON DELETE SET NULL')
        conn.execute('UPDATE chauffeurs SET tracteur_attitre_id = tracteur_id')
    if 'remorque_attitree_id' not in colonnes:
        conn.execute('ALTER TABLE chauffeurs ADD COLUMN remorque_attitree_id INTEGER REFERENCES remorques(id) ON DELETE SET NULL')
        conn.execute('UPDATE chauffeurs SET remorque_attitree_id = remorque_id')
    if 'derniere_utilisation' not in colonnes:
        conn.execute('ALTER TABLE chauffeurs ADD COLUMN derniere_utilisation TEXT')
    conn.commit()


def seed_admin(identifiant=None, mot_de_passe=None):
    """Crée le tout premier compte modérateur si la base est vide.
    En production, définissez ADMIN_IDENTIFIANT et ADMIN_MOTDEPASSE en variables
    d'environnement plutôt que de garder les valeurs de démonstration par défaut."""
    identifiant = identifiant or os.environ.get('ADMIN_IDENTIFIANT', 'admin')
    mot_de_passe = mot_de_passe or os.environ.get('ADMIN_MOTDEPASSE', 'blondel2026')
    from werkzeug.security import generate_password_hash
    conn = get_connection()
    existe = conn.execute(
        "SELECT id FROM utilisateurs WHERE role = 'moderateur' LIMIT 1"
    ).fetchone()
    if not existe:
        conn.execute(
            "INSERT INTO utilisateurs (identifiant, mot_de_passe_hash, role) VALUES (?, ?, 'moderateur')",
            (identifiant, generate_password_hash(mot_de_passe))
        )
        conn.commit()
        print(f"Compte modérateur initial créé : {identifiant} / {mot_de_passe}")
    conn.close()


def _migrer_email_utilisateur(conn):
    """Ajoute l'adresse e-mail des comptes (utilisée pour la réinitialisation du mot de passe du modérateur)."""
    colonnes = {row['name'] for row in conn.execute("PRAGMA table_info(utilisateurs)").fetchall()}
    if 'email' not in colonnes:
        conn.execute('ALTER TABLE utilisateurs ADD COLUMN email TEXT')
        conn.commit()


def _migrer_tracteur_actif(conn):
    """Un tracteur peut être mis « inactif » (vendu, à l'arrêt...) sans être supprimé : il garde tout son historique (TICPE, pleins...)."""
    colonnes = {row['name'] for row in conn.execute("PRAGMA table_info(tracteurs)").fetchall()}
    if colonnes and 'actif' not in colonnes:
        conn.execute('ALTER TABLE tracteurs ADD COLUMN actif INTEGER NOT NULL DEFAULT 1')
        conn.commit()


def _migrer_plein_paiement(conn):
    """Ajoute aux pleins le moyen de paiement ('cb' ou 'leclerc'). Les anciens pleins restent à NULL (non précisé)."""
    colonnes = {row['name'] for row in conn.execute("PRAGMA table_info(pleins_carburant)").fetchall()}
    if colonnes and 'moyen_paiement' not in colonnes:
        conn.execute('ALTER TABLE pleins_carburant ADD COLUMN moyen_paiement TEXT')
        conn.commit()
