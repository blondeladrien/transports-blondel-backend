"""Scanner de documents (OpenCV) : repère la feuille sur une photo, la redresse, supprime l'environnement,
les ombres et les reflets. Utilisé pour les lettres de voiture photographiées par les chauffeurs.

Fonction principale : traiter_photo(octets_jpeg, mode='couleur', recadrer=True) -> (octets_jpeg, recadree)
  mode : 'couleur' (couleurs conservées), 'nb' (noir et blanc net) ou 'brut' (photo redimensionnée seulement)
"""
import io

import cv2
import numpy as np
from PIL import Image

cv2.setNumThreads(1)       # un seul fil : moins de mémoire sur le petit serveur

COTE_MAX_ENTREE = 3000      # la photo est réduite à ce côté maximum avant traitement
COTE_MAX_SORTIE = 3508      # A4 à 300 dpi
RATIO_A4 = 1.4142


# ----------------------------------------------------------------------------------------------
# Chargement
# ----------------------------------------------------------------------------------------------
def _charger(octets):
    """Décode la photo en BGR (une seule copie en mémoire), applique l'orientation EXIF et réduit si besoin."""
    orientation = 1
    try:
        orientation = Image.open(io.BytesIO(octets)).getexif().get(0x0112, 1)
    except Exception:
        pass
    bgr = cv2.imdecode(np.frombuffer(octets, np.uint8), cv2.IMREAD_COLOR)
    if bgr is None:
        raise ValueError('image illisible')
    rotation = {3: cv2.ROTATE_180, 6: cv2.ROTATE_90_CLOCKWISE, 8: cv2.ROTATE_90_COUNTERCLOCKWISE}.get(orientation)
    if rotation is not None:
        bgr = cv2.rotate(bgr, rotation)
    plus_grand = max(bgr.shape[:2])
    if plus_grand > COTE_MAX_ENTREE:
        r = COTE_MAX_ENTREE / plus_grand
        bgr = cv2.resize(bgr, (round(bgr.shape[1] * r), round(bgr.shape[0] * r)), interpolation=cv2.INTER_AREA)
    return bgr


def _encoder(bgr, qualite=88):
    ok, tampon = cv2.imencode('.jpg', bgr, [cv2.IMWRITE_JPEG_QUALITY, qualite, cv2.IMWRITE_JPEG_OPTIMIZE, 1])
    if not ok:
        raise ValueError('encodage impossible')
    return tampon.tobytes()


# ----------------------------------------------------------------------------------------------
# Détection de la feuille
# ----------------------------------------------------------------------------------------------
def _ordonner(pts):
    pts = np.array(pts, dtype=np.float32).reshape(4, 2)
    s = pts.sum(axis=1)
    d = np.diff(pts, axis=1).ravel()
    return np.array([pts[np.argmin(s)], pts[np.argmin(d)], pts[np.argmax(s)], pts[np.argmax(d)]], dtype=np.float32)   # HG, HD, BD, BG


def _noyau(taille):
    taille = max(3, int(taille) | 1)
    return cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (taille, taille))


def _plus_grande_zone(masque, min_fraction=0.1):
    """Plus grande composante du masque (trous remplis), sous forme de contour, ou None."""
    contours, _ = cv2.findContours(masque, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    if not contours:
        return None
    c = max(contours, key=cv2.contourArea)
    if cv2.contourArea(c) < min_fraction * masque.shape[0] * masque.shape[1]:
        return None
    return c


def _quadrilatere(contour, h, w):
    """Quatre coins à partir d'un contour : polygone simplifié si possible, sinon rectangle englobant."""
    hull = cv2.convexHull(contour)
    peri = cv2.arcLength(hull, True)
    quad = None
    for eps in (0.01, 0.015, 0.02, 0.03, 0.04, 0.05, 0.07):
        approx = cv2.approxPolyDP(hull, eps * peri, True)
        if len(approx) == 4:
            quad = approx.reshape(4, 2).astype(np.float32)
            break
    if quad is None:
        quad = cv2.boxPoints(cv2.minAreaRect(hull)).astype(np.float32)
    return _ordonner(quad)


def _quad_valide(quad, h, w):
    """Forme plausible d'une feuille : angles proches de 90°, côtés opposés comparables, assez grande."""
    aire = cv2.contourArea(quad)
    if aire < 0.15 * h * w:
        return False
    for i in range(4):
        a, b, c = quad[i - 1], quad[i], quad[(i + 1) % 4]
        v1, v2 = a - b, c - b
        cos = float(np.dot(v1, v2) / (np.linalg.norm(v1) * np.linalg.norm(v2) + 1e-9))
        if abs(cos) > 0.5:       # angle hors de 60°–120°
            return False
    cotes = [np.linalg.norm(quad[(i + 1) % 4] - quad[i]) for i in range(4)]
    if min(cotes) < 0.2 * max(cotes):
        return False
    if cotes[0] / (cotes[2] + 1e-9) > 1.5 or cotes[2] / (cotes[0] + 1e-9) > 1.5 or cotes[1] / (cotes[3] + 1e-9) > 1.5 or cotes[3] / (cotes[1] + 1e-9) > 1.5:
        return False
    return True


def _support_des_bords(quad, lab, largeur_bande):
    """Pour chaque côté : part des points où l'on passe réellement de « papier » (dedans) à « autre chose » (dehors),
    c'est-à-dire où la couleur moyenne juste dedans et juste dehors est franchement différente.
    Renvoie (pire côté, moyenne, nombre de côtés non vérifiables car sur le bord de la photo)."""
    h, w = lab.shape[:2]
    centre = quad.mean(axis=0)
    supports, bords_photo = [], 0
    for i in range(4):
        a, b = quad[i], quad[(i + 1) % 4]
        longueur = np.linalg.norm(b - a)
        direction = (b - a) / (longueur + 1e-9)
        normale = np.array([-direction[1], direction[0]])
        if np.dot(normale, centre - (a + b) / 2) < 0:
            normale = -normale                   # vers l'intérieur de la feuille
        n = max(24, int(longueur / 5))
        ok = total = hors = 0
        for t in np.linspace(0.05, 0.95, n):
            p = a + (b - a) * t
            dedans = p + normale * (largeur_bande * 1.6)
            dehors = p - normale * (largeur_bande * 1.6)
            if not (0 <= dehors[0] < w and 0 <= dehors[1] < h and 0 <= dedans[0] < w and 0 <= dedans[1] < h):
                hors += 1
                continue
            r = max(1, largeur_bande // 2)
            def moy(q):
                x, y = int(q[0]), int(q[1])
                return lab[max(0, y - r):y + r + 1, max(0, x - r):x + r + 1].reshape(-1, 3).mean(axis=0)
            d_in, d_out = moy(dedans), moy(dehors)
            total += 1
            if np.linalg.norm(d_in - d_out) > 11:      # écart de couleur net (échelle Lab d'OpenCV)
                ok += 1
        if hors > 0.6 * n:
            bords_photo += 1                          # côté confondu avec le bord de la photo : la feuille est coupée là
            supports.append(1.0)
        else:
            supports.append(ok / total if total else 0.0)
    return min(supports), float(np.mean(supports)), bords_photo


def _candidats(petit):
    """Plusieurs façons de séparer la feuille du décor ; chacune donne un masque binaire (255 = feuille probable)."""
    h, w = petit.shape[:2]
    flou = cv2.GaussianBlur(petit, (5, 5), 0)
    gris = cv2.cvtColor(flou, cv2.COLOR_BGR2GRAY)
    hsv = cv2.cvtColor(flou, cv2.COLOR_BGR2HSV)
    sat = hsv[:, :, 1].astype(np.float32)
    masques = []

    # A. zone claire (Otsu sur la luminosité), le texte est comblé par une grande fermeture
    _, m = cv2.threshold(gris, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    masques.append(m)

    # B. clair ET peu coloré (papier blanc ou légèrement teinté) : écarte le bois, le carrelage coloré...
    seuil_v = max(60.0, float(np.percentile(gris, 60)) * 0.75)
    ref_sat = float(np.median(sat[gris > np.percentile(gris, 75)]))
    m = ((gris > seuil_v) & (sat < ref_sat + 45)).astype(np.uint8) * 255
    masques.append(m)

    # C. « inverse » : décor sombre → feuille = ce qui n'est pas sombre
    seuil_sombre = float(np.percentile(gris, 25))
    m = (gris > min(seuil_sombre * 1.25, 140)).astype(np.uint8) * 255
    masques.append(m)

    # D. GrabCut : on part du centre (probablement feuille) et des bords (probablement décor)
    try:
        gc_masque = np.full((h, w), cv2.GC_PR_BGD, np.uint8)
        gc_masque[int(h * 0.12):int(h * 0.88), int(w * 0.12):int(w * 0.88)] = cv2.GC_PR_FGD
        gc_masque[int(h * 0.30):int(h * 0.70), int(w * 0.30):int(w * 0.70)] = cv2.GC_FGD
        bord = max(2, int(min(h, w) * 0.012))
        gc_masque[:bord, :] = cv2.GC_BGD; gc_masque[-bord:, :] = cv2.GC_BGD; gc_masque[:, :bord] = cv2.GC_BGD; gc_masque[:, -bord:] = cv2.GC_BGD
        bgd, fgd = np.zeros((1, 65), np.float64), np.zeros((1, 65), np.float64)
        cv2.grabCut(flou, gc_masque, None, bgd, fgd, 4, cv2.GC_INIT_WITH_MASK)
        m = ((gc_masque == cv2.GC_FGD) | (gc_masque == cv2.GC_PR_FGD)).astype(np.uint8) * 255
        masques.append(m)
    except cv2.error:
        pass

    # E. contours (Canny) refermés et remplis
    bords = cv2.Canny(gris, 30, 100)
    bords = cv2.dilate(bords, _noyau(min(h, w) * 0.012))
    bords = cv2.morphologyEx(bords, cv2.MORPH_CLOSE, _noyau(min(h, w) * 0.03))
    contours, _ = cv2.findContours(bords, cv2.RETR_EXTERNAL, cv2.CHAIN_APPROX_SIMPLE)
    m = np.zeros((h, w), np.uint8)
    for c in contours:
        if cv2.contourArea(c) > 0.02 * h * w:
            cv2.drawContours(m, [c], -1, 255, -1)
    masques.append(m)
    return masques, gris


def detecter_feuille(bgr):
    """Quatre coins de la feuille dans les coordonnées de l'image d'origine (HG, HD, BD, BG), ou None."""
    H, W = bgr.shape[:2]
    echelle = 900.0 / max(H, W)
    petit = cv2.resize(bgr, (round(W * echelle), round(H * echelle)), interpolation=cv2.INTER_AREA) if echelle < 1 else bgr.copy()
    h, w = petit.shape[:2]
    masques, gris = _candidats(petit)
    lab = cv2.cvtColor(cv2.GaussianBlur(petit, (5, 5), 0), cv2.COLOR_BGR2LAB)
    meilleur, meilleur_score = None, 0.0
    for m in masques:
        for fermeture in (0.035, 0.015):
            f = cv2.morphologyEx(m, cv2.MORPH_CLOSE, _noyau(min(h, w) * fermeture))
            f = cv2.morphologyEx(f, cv2.MORPH_OPEN, _noyau(min(h, w) * 0.012))
            contour = _plus_grande_zone(f)
            if contour is None:
                continue
            # la zone remplie : on évite que des trous (texte, ombres) faussent le contour
            plein = np.zeros((h, w), np.uint8)
            cv2.drawContours(plein, [contour], -1, 255, -1)
            quad = _quadrilatere(contour, h, w)
            if not _quad_valide(quad, h, w):
                continue
            pire, moyen, bords_photo = _support_des_bords(quad, lab, max(4, int(min(h, w) * 0.012)))
            if bords_photo > 1:
                continue
            aire = cv2.contourArea(quad) / (h * w)
            remplissage = cv2.contourArea(contour) / max(1.0, cv2.contourArea(quad))
            if pire < 0.3 or moyen < 0.6 or remplissage < 0.85:
                continue
            score = moyen + 0.35 * min(aire, 0.95) + 0.25 * min(1.0, remplissage)
            if score > meilleur_score:
                meilleur, meilleur_score = quad, score
    if meilleur is None:
        return None
    return meilleur / echelle if echelle < 1 else meilleur


def _agrandir(quad, fraction):
    """Écarte légèrement les coins du centre (pour ne jamais rogner l'impression au bord)."""
    centre = quad.mean(axis=0)
    return centre + (quad - centre) * (1.0 + fraction)


# ----------------------------------------------------------------------------------------------
# Redressement
# ----------------------------------------------------------------------------------------------
def redresser(bgr, quad):
    hg, hd, bd, bg = quad
    largeur = max(np.linalg.norm(hd - hg), np.linalg.norm(bd - bg))
    hauteur = max(np.linalg.norm(bg - hg), np.linalg.norm(bd - hd))
    if largeur < 50 or hauteur < 50:
        return None
    ratio = hauteur / largeur
    for cible in (RATIO_A4, 1 / RATIO_A4):                 # feuille A4 : on rétablit les proportions exactes si on en est proche
        if abs(ratio - cible) / cible < 0.07:
            if cible > 1:
                hauteur = largeur * cible
            else:
                largeur = hauteur / cible
            break
    echelle = COTE_MAX_SORTIE / max(largeur, hauteur)
    if echelle > 1.0 and max(largeur, hauteur) > 1800:
        echelle = 1.0
    if echelle > 1.5:
        echelle = 1.5
    largeur, hauteur = int(round(largeur * echelle)), int(round(hauteur * echelle))
    dest = np.array([[0, 0], [largeur - 1, 0], [largeur - 1, hauteur - 1], [0, hauteur - 1]], dtype=np.float32)
    matrice = cv2.getPerspectiveTransform(quad.astype(np.float32), dest)
    return cv2.warpPerspective(bgr, matrice, (largeur, hauteur), flags=cv2.INTER_CUBIC, borderMode=cv2.BORDER_REPLICATE)


def rogner_bords(bgr):
    """Retire de fines bandes de décor restant sur les bords (lignes nettement plus sombres ou plus colorées que le papier)."""
    h, w = bgr.shape[:2]
    petit = cv2.resize(bgr, (max(20, w // 6), max(20, h // 6)), interpolation=cv2.INTER_AREA)
    gris = cv2.cvtColor(petit, cv2.COLOR_BGR2GRAY).astype(np.float32)
    hsv = cv2.cvtColor(petit, cv2.COLOR_BGR2HSV)
    papier = float(np.percentile(gris[int(gris.shape[0] * .2):int(gris.shape[0] * .8), int(gris.shape[1] * .2):int(gris.shape[1] * .8)], 80))
    # « décor » : sombre ou fortement coloré non bleu (le bleu est l'encre imprimée)
    teinte = hsv[:, :, 0]
    colore = (hsv[:, :, 1] > 70) & ~((teinte > 95) & (teinte < 135))
    decor = ((gris < 0.45 * papier) & (hsv[:, :, 1] < 70)) | colore
    lignes = decor.mean(axis=1)
    colonnes = decor.mean(axis=0)
    sh, sw = decor.shape

    def compter(profil, maxi):
        n = 0
        while n < maxi and profil[n] > 0.55:
            n += 1
        return n
    haut, bas = compter(lignes, int(sh * 0.05)), compter(lignes[::-1], int(sh * 0.05))
    gauche, droite = compter(colonnes, int(sw * 0.05)), compter(colonnes[::-1], int(sw * 0.05))
    if not (haut or bas or gauche or droite):
        return bgr
    m = 1
    x0, x1 = (gauche + m) * 6 if gauche else 0, w - ((droite + m) * 6 if droite else 0)
    y0, y1 = (haut + m) * 6 if haut else 0, h - ((bas + m) * 6 if bas else 0)
    return bgr[y0:y1, x0:x1]


# ----------------------------------------------------------------------------------------------
# Nettoyage : ombres, reflets, dominante de couleur, contraste
# ----------------------------------------------------------------------------------------------
def _fond(canal_petit, taille):
    """Fond de page estimé par une « fermeture » (efface le texte et les bandeaux fins, garde les bords d'ombre)."""
    k = _noyau(taille)
    ferme = cv2.morphologyEx(canal_petit, cv2.MORPH_CLOSE, k)
    return cv2.GaussianBlur(ferme, (0, 0), max(1.0, taille / 6.0))


def nettoyer(bgr, mode='couleur'):
    """Tout en entiers 8 bits (pas de tableaux décimaux géants) : le serveur a peu de mémoire."""
    h, w = bgr.shape[:2]
    echelle = 800.0 / max(h, w)
    petit = cv2.resize(bgr, (max(16, round(w * echelle)), max(16, round(h * echelle))), interpolation=cv2.INTER_AREA)
    taille = max(9, int(max(petit.shape[:2]) * 0.035))          # plus large que les bandeaux imprimés, plus fin que les ombres
    x = np.arange(256, dtype=np.float32) / 255.0
    if mode == 'nb':
        gris = cv2.cvtColor(petit, cv2.COLOR_BGR2GRAY)
        fond = np.maximum(cv2.resize(_fond(gris, taille), (w, h), interpolation=cv2.INTER_CUBIC), 40)
        ratio = cv2.divide(cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY), fond, scale=255)
        lut = (np.clip((x - 0.5) / (0.88 - 0.5), 0, 1) ** 1.6 * 255).astype(np.uint8)
        sortie = cv2.cvtColor(cv2.LUT(ratio, lut), cv2.COLOR_GRAY2BGR)
        del fond, ratio
    else:
        lut = (np.clip(x / 0.93, 0, 1) ** 1.5 * 255).astype(np.uint8)      # le papier devient blanc, l'encre plus dense
        canaux = []
        for c_petit, c in zip(cv2.split(petit), cv2.split(bgr)):
            fond = np.maximum(cv2.resize(_fond(c_petit, taille), (w, h), interpolation=cv2.INTER_CUBIC), 40)
            canaux.append(cv2.LUT(cv2.divide(c, fond, scale=255), lut))
            del fond
        sortie = cv2.merge(canaux)
        del canaux
        gris = cv2.cvtColor(cv2.cvtColor(sortie, cv2.COLOR_BGR2GRAY), cv2.COLOR_GRAY2BGR)
        sortie = cv2.addWeighted(sortie, 1.35, gris, -0.35, 0)             # couleurs plus vives (bandeaux bleus, stylo)
        del gris
    flou = cv2.GaussianBlur(sortie, (0, 0), 1.2)               # netteté : léger masque flou
    return cv2.addWeighted(sortie, 1.8, flou, -0.8, 0)


# ----------------------------------------------------------------------------------------------
def traiter_photo(octets, mode='couleur', recadrer=True):
    """Photo -> (JPEG propre, recadree). Ne lève jamais d'erreur de traitement : en cas de doute on garde la photo entière."""
    bgr = _charger(octets)
    recadree = False
    if recadrer:
        try:
            quad = detecter_feuille(bgr)
            if quad is not None:
                redresse = redresser(bgr, _agrandir(quad, 0.004))
                if redresse is not None:
                    bgr = rogner_bords(redresse)
                    recadree = True
        except Exception:
            pass
    if mode in ('couleur', 'nb'):
        try:
            bgr = nettoyer(bgr, mode)
        except Exception:
            pass
    long = max(bgr.shape[:2])
    if long > COTE_MAX_SORTIE:
        r = COTE_MAX_SORTIE / long
        bgr = cv2.resize(bgr, (round(bgr.shape[1] * r), round(bgr.shape[0] * r)), interpolation=cv2.INTER_AREA)
    return _encoder(bgr), recadree
