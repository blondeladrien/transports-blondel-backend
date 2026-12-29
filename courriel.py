"""Envoi d'e-mails (réinitialisation du mot de passe) par SMTP.

Variables d'environnement à définir sur Render :
  SMTP_UTILISATEUR    adresse d'envoi, ex. adrien@gmail.com
  SMTP_MOT_DE_PASSE   mot de passe d'APPLICATION (pas le mot de passe habituel de la boîte)
  SMTP_HOTE           facultatif, smtp.gmail.com par défaut
  SMTP_PORT           facultatif, 587 par défaut (STARTTLS) ; 465 = SSL
  SMTP_EXPEDITEUR     facultatif, adresse affichée comme expéditeur (par défaut SMTP_UTILISATEUR)
"""
import os
import smtplib
import ssl
from email.message import EmailMessage


def courriel_configure():
    return bool(os.environ.get('SMTP_UTILISATEUR') and os.environ.get('SMTP_MOT_DE_PASSE'))


def envoyer_courriel(destinataire, sujet, texte):
    """Envoie un e-mail texte. Renvoie True si le serveur d'e-mails l'a accepté, False sinon (jamais d'exception)."""
    if not courriel_configure():
        print('[courriel] SMTP non configuré : e-mail non envoyé.', flush=True)
        return False
    utilisateur = os.environ['SMTP_UTILISATEUR']
    message = EmailMessage()
    message['Subject'] = sujet
    message['From'] = os.environ.get('SMTP_EXPEDITEUR') or utilisateur
    message['To'] = destinataire
    message.set_content(texte, cte='8bit')
    hote = os.environ.get('SMTP_HOTE', 'smtp.gmail.com')
    port = int(os.environ.get('SMTP_PORT', '587'))
    try:
        if port == 465:
            with smtplib.SMTP_SSL(hote, port, timeout=15, context=ssl.create_default_context()) as s:
                s.login(utilisateur, os.environ['SMTP_MOT_DE_PASSE'])
                s.send_message(message)
        else:
            with smtplib.SMTP(hote, port, timeout=15) as s:
                if os.environ.get('SMTP_SANS_TLS') != '1':
                    s.starttls(context=ssl.create_default_context())
                s.login(utilisateur, os.environ['SMTP_MOT_DE_PASSE'])
                s.send_message(message)
        return True
    except Exception as erreur:
        print(f'[courriel] échec de l\'envoi : {erreur}', flush=True)
        return False
