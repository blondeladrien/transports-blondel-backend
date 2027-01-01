-- ============================================================
-- Transports A.Blondel — Schéma de base de données
-- ============================================================

PRAGMA foreign_keys = ON;

-- --- Comptes utilisateurs (modérateurs et chauffeurs) ---
CREATE TABLE IF NOT EXISTS utilisateurs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identifiant TEXT UNIQUE NOT NULL,
    mot_de_passe_hash TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('moderateur', 'chauffeur')),
    actif INTEGER NOT NULL DEFAULT 1,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Messagerie générale (tous les chauffeurs + le modérateur) ---
CREATE TABLE IF NOT EXISTS messages (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    utilisateur_id INTEGER NOT NULL,
    auteur_nom TEXT NOT NULL,
    auteur_role TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'texte',     -- 'texte' | 'position' | 'trajet'
    texte TEXT,
    latitude REAL,
    longitude REAL,
    depart TEXT,
    arrivee TEXT,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE INDEX IF NOT EXISTS idx_messages_cree ON messages(id);

-- --- Carnet de mots de passe du modérateur (contenu chiffré sur le serveur, jamais stocké en clair) ---
CREATE TABLE IF NOT EXISTS coffre_entrees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    contenu TEXT NOT NULL,
    maj_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Réinitialisation du mot de passe par e-mail : jetons à usage unique (seule l'empreinte du jeton est conservée) ---
CREATE TABLE IF NOT EXISTS reinitialisations_mdp (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    utilisateur_id INTEGER NOT NULL,
    jeton_hash TEXT NOT NULL,
    expire_le TEXT NOT NULL,
    utilise INTEGER NOT NULL DEFAULT 0,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Chauffeurs (fiche complète, liée à un compte utilisateur) ---
CREATE TABLE IF NOT EXISTS chauffeurs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    utilisateur_id INTEGER REFERENCES utilisateurs(id) ON DELETE SET NULL,
    nom_complet TEXT NOT NULL,
    telephone TEXT,
    numero_permis TEXT,
    tracteur_id INTEGER REFERENCES tracteurs(id) ON DELETE SET NULL,
    remorque_id INTEGER REFERENCES remorques(id) ON DELETE SET NULL,
    tracteur_attitre_id INTEGER REFERENCES tracteurs(id) ON DELETE SET NULL,
    remorque_attitree_id INTEGER REFERENCES remorques(id) ON DELETE SET NULL,
    derniere_utilisation TEXT,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Tracteurs routiers ---
CREATE TABLE IF NOT EXISTS tracteurs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    immatriculation TEXT UNIQUE NOT NULL,
    modele TEXT,
    kilometrage INTEGER DEFAULT 0,
    date_controle_technique TEXT,
    date_rdv_controle_technique TEXT,
    date_assurance TEXT,
    date_extincteur TEXT,
    date_chronotachygraphe TEXT,
    date_tachylimiteur TEXT,
    actif INTEGER NOT NULL DEFAULT 1,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Remorques ---
CREATE TABLE IF NOT EXISTS remorques (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    immatriculation TEXT UNIQUE NOT NULL,
    type TEXT,
    tracteur_id INTEGER REFERENCES tracteurs(id) ON DELETE SET NULL,
    date_controle_technique TEXT,
    date_rdv_controle_technique TEXT,
    date_assurance TEXT,
    date_extincteur TEXT,
    date_chronotachygraphe TEXT,
    date_tachylimiteur TEXT,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Documents personnels des chauffeurs (dates d'échéance) ---
CREATE TABLE IF NOT EXISTS documents_chauffeurs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chauffeur_id INTEGER NOT NULL REFERENCES chauffeurs(id) ON DELETE CASCADE,
    carte_identite TEXT,
    permis TEXT,
    passeport TEXT,
    carte_conducteur TEXT,
    adr TEXT,
    chronotachygraphe TEXT,
    UNIQUE(chauffeur_id)
);

-- --- Missions ---
-- --- Clients (utilisés lors de la création des missions) ---
CREATE TABLE IF NOT EXISTS clients (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    nom TEXT UNIQUE NOT NULL,
    adresse TEXT,
    contact TEXT,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS missions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chauffeur_id INTEGER NOT NULL REFERENCES chauffeurs(id) ON DELETE CASCADE,
    date_mission TEXT NOT NULL,
    heure_depart TEXT,
    client TEXT,
    adresse TEXT,
    chef_de_chantier TEXT,
    document_url TEXT,
    statut TEXT NOT NULL DEFAULT 'a_venir' CHECK(statut IN ('a_venir', 'en_cours', 'livree', 'incident')),
    acceptee INTEGER NOT NULL DEFAULT 0,
    acceptee_le TEXT,
    realisee INTEGER NOT NULL DEFAULT 0,
    realisee_le TEXT,
    nombre_tours INTEGER,
    remarque TEXT,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Déclarations de journée (prise/fin de service, kilométrage) ---
CREATE TABLE IF NOT EXISTS declarations_journee (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chauffeur_id INTEGER NOT NULL REFERENCES chauffeurs(id) ON DELETE CASCADE,
    date_jour TEXT NOT NULL,
    heure_prise_service TEXT,
    heure_fin_service TEXT,
    km_depart INTEGER,
    km_arrivee INTEGER,
    tracteur_id INTEGER REFERENCES tracteurs(id) ON DELETE SET NULL,
    UNIQUE(chauffeur_id, date_jour)
);

-- --- Indemnités (frais de route) déclarées par jour ---
CREATE TABLE IF NOT EXISTS indemnites (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chauffeur_id INTEGER NOT NULL REFERENCES chauffeurs(id) ON DELETE CASCADE,
    date_jour TEXT NOT NULL,
    casse_croute INTEGER NOT NULL DEFAULT 0,
    repas_nuit INTEGER NOT NULL DEFAULT 0,
    repas INTEGER NOT NULL DEFAULT 0,
    petit_decouche INTEGER NOT NULL DEFAULT 0,
    grand_decouche INTEGER NOT NULL DEFAULT 0,
    commentaire TEXT,
    UNIQUE(chauffeur_id, date_jour)
);

-- --- Achats déclarés (pro ou perso) ---
CREATE TABLE IF NOT EXISTS achats (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chauffeur_id INTEGER NOT NULL REFERENCES chauffeurs(id) ON DELETE CASCADE,
    type TEXT NOT NULL CHECK(type IN ('pro', 'perso')),
    date_achat TEXT NOT NULL,
    description TEXT,
    montant REAL NOT NULL,
    categorie TEXT,
    taux_tva REAL,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Pleins de carburant ---
CREATE TABLE IF NOT EXISTS pleins_carburant (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    tracteur_id INTEGER NOT NULL REFERENCES tracteurs(id) ON DELETE CASCADE,
    chauffeur_id INTEGER REFERENCES chauffeurs(id) ON DELETE SET NULL,
    type_carburant TEXT NOT NULL DEFAULT 'gazoil' CHECK(type_carburant IN ('gazoil', 'adblue')),
    date_plein TEXT NOT NULL,
    kilometrage INTEGER,
    litres REAL,
    prix_total REAL,
    moyen_paiement TEXT,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Facturation ---
CREATE TABLE IF NOT EXISTS facturation (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mission_id INTEGER REFERENCES missions(id) ON DELETE SET NULL,
    chauffeur_id INTEGER NOT NULL REFERENCES chauffeurs(id) ON DELETE CASCADE,
    date_mission TEXT NOT NULL,
    client TEXT NOT NULL,
    numero_facture TEXT,
    date_facturation TEXT,
    note TEXT,
    montant_ttc REAL,
    taux_tva REAL NOT NULL DEFAULT 20,
    montant_ht REAL,
    facture_groupee_id INTEGER,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Gestion : charges saisies à la main (montants TTC) ---
CREATE TABLE IF NOT EXISTS charges_manuelles (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    date_charge TEXT NOT NULL,
    libelle TEXT NOT NULL,
    categorie TEXT NOT NULL,
    montant_ttc REAL NOT NULL,
    taux_tva REAL NOT NULL DEFAULT 20,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Gestion : paramètres (taux de TVA des charges reprises automatiquement) ---
CREATE TABLE IF NOT EXISTS parametres_gestion (
    cle TEXT PRIMARY KEY,
    valeur TEXT NOT NULL
);

-- --- Facturation : factures globales couvrant plusieurs lignes sans montant (payé au nombre de tours) ---
CREATE TABLE IF NOT EXISTS factures_groupees (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    mois TEXT NOT NULL,
    numero_facture TEXT,
    date_facturation TEXT,
    montant_ht REAL NOT NULL,
    taux_tva REAL NOT NULL DEFAULT 20,
    clients TEXT,
    note TEXT,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Gestion : salaires NETS mensuels par chauffeur (indemnités de route incluses) ---
-- Pas de clé étrangère : l'historique comptable doit survivre à la suppression d'un chauffeur.
CREATE TABLE IF NOT EXISTS salaires (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chauffeur_id INTEGER NOT NULL,
    chauffeur_nom TEXT,
    mois TEXT NOT NULL,
    brut REAL NOT NULL DEFAULT 0,
    charges_patronales REAL NOT NULL DEFAULT 0,
    net_paye REAL,
    UNIQUE(chauffeur_id, mois)
);

-- --- Gestion : primes (prime de partage de la valeur, prime exceptionnelle...) saisies à la main, par chauffeur et par mois ---
CREATE TABLE IF NOT EXISTS primes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chauffeur_id INTEGER NOT NULL,
    chauffeur_nom TEXT,
    mois TEXT NOT NULL,
    type TEXT NOT NULL DEFAULT 'ppv',
    montant REAL NOT NULL,
    note TEXT,
    cree_le TEXT DEFAULT CURRENT_TIMESTAMP
);

-- --- Gestion : suivi de la DSN (déclaration sociale nominative) de chaque mois ---
CREATE TABLE IF NOT EXISTS dsn_mensuelles (
    mois TEXT PRIMARY KEY,
    date_depot TEXT,
    montant REAL,
    note TEXT
);

-- --- Gestion : charges fixes récurrentes (loyer, crédit, assurance...) saisies une seule fois ---
CREATE TABLE IF NOT EXISTS charges_fixes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    libelle TEXT NOT NULL,
    categorie TEXT NOT NULL,
    montant_ttc REAL NOT NULL,
    taux_tva REAL NOT NULL DEFAULT 20,
    frequence TEXT NOT NULL DEFAULT 'mensuelle' CHECK(frequence IN ('mensuelle', 'trimestrielle', 'annuelle')),
    date_debut TEXT NOT NULL,
    date_fin TEXT,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Gestion : produits exceptionnels (recettes hors missions : vente de véhicule, subvention, remboursement...) ---
CREATE TABLE IF NOT EXISTS produits_exceptionnels (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    date_produit TEXT NOT NULL,
    libelle TEXT NOT NULL,
    montant_ttc REAL NOT NULL,
    taux_tva REAL NOT NULL DEFAULT 20,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Accès comptable : un seul compte, en lecture seule sur l'espace Gestion ---
-- 'version' change à chaque modification (mot de passe, identifiant) : les anciennes sessions deviennent invalides.
CREATE TABLE IF NOT EXISTS acces_comptable (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    identifiant TEXT NOT NULL UNIQUE,
    mot_de_passe_hash TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);

-- --- Gestion : fiche « taxe à l'essieu » (taxe annuelle sur les véhicules lourds), par véhicule et par année ---
CREATE TABLE IF NOT EXISTS taxe_essieu_vehicules (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    annee INTEGER NOT NULL,
    vehicule_type TEXT NOT NULL CHECK(vehicule_type IN ('tracteur', 'remorque')),
    vehicule_id INTEGER NOT NULL,
    date_premiere_circulation TEXT,
    date_premiere_immat_france TEXT,
    mode_utilisation TEXT,
    nb_essieux INTEGER,
    ptac_tonnes REAL,
    suspension_pneumatique INTEGER,
    date_debut TEXT,
    date_fin TEXT,
    exonere INTEGER NOT NULL DEFAULT 0,
    motif_exoneration TEXT,
    note TEXT,
    UNIQUE(annee, vehicule_type, vehicule_id)
);

-- --- Vacances des chauffeurs : une période + un enregistrement par jour compté ---
CREATE TABLE IF NOT EXISTS vacances_chauffeurs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chauffeur_id INTEGER NOT NULL REFERENCES chauffeurs(id) ON DELETE CASCADE,
    date_debut TEXT NOT NULL,
    date_fin TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'ouvres',
    note TEXT,
    cree_le TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS vacances_jours (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    vacances_id INTEGER NOT NULL REFERENCES vacances_chauffeurs(id) ON DELETE CASCADE,
    chauffeur_id INTEGER NOT NULL REFERENCES chauffeurs(id) ON DELETE CASCADE,
    date_jour TEXT NOT NULL,
    UNIQUE(chauffeur_id, date_jour)
);


-- --- Lettres de voiture scannées par les chauffeurs (les images sont des fichiers à côté de la base) ---
CREATE TABLE IF NOT EXISTS lettres_voiture (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    chauffeur_id INTEGER NOT NULL REFERENCES chauffeurs(id) ON DELETE CASCADE,
    date_lettre TEXT NOT NULL,
    note TEXT,
    statut TEXT NOT NULL DEFAULT 'nouvelle' CHECK(statut IN ('nouvelle', 'traitee')),
    nb_pages INTEGER NOT NULL DEFAULT 0,
    cree_le TEXT NOT NULL DEFAULT (datetime('now'))
);
