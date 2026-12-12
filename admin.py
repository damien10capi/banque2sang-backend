import os
import secrets
import html
import datetime
import logging
from typing import Dict, List
from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from sqlalchemy.orm import Session
from models import User, AlerteSOS, Conversation, Message

# Configuration des logs de sécurité (traçabilité des actions admin)
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("banque2sang_admin")

router = APIRouter(prefix="/admin", tags=["Administration"])
security = HTTPBasic()

# --- PROTECTION ANTI-FORCE BRUTE (RATE LIMITING PAR IP) ---
MAX_TENTATIVES = 5
DUREE_BLOCAGE_MINUTES = 15

# Dictionnaire en mémoire : { "ip_address": [datetime_tentative_1, ...] }
tentatives_echouees: Dict[str, List[datetime.datetime]] = {}

def get_client_ip(request: Request) -> str:
    # Prend en compte les proxys cloud comme Render (X-Forwarded-For)
    forwarded_for = request.headers.get("X-Forwarded-For")
    if forwarded_for:
        return forwarded_for.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

def verifier_blocage_ip(ip: str) -> None:
    maintenant = datetime.datetime.utcnow()
    limite = maintenant - datetime.timedelta(minutes=DUREE_BLOCAGE_MINUTES)
    
    # Nettoyer les anciennes tentatives expirées
    historique = [t for t in tentatives_echouees.get(ip, []) if t > limite]
    tentatives_echouees[ip] = historique

    if len(historique) >= MAX_TENTATIVES:
        temps_restant = int((historique[0] + datetime.timedelta(minutes=DUREE_BLOCAGE_MINUTES) - maintenant).total_seconds() // 60) + 1
        logger.error(f"[BLOCAGE FORCE BRUTE] Accès refusé pour IP {ip} ({temps_restant} min restantes)")
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Trop de tentatives échouées. Adresse IP bloquée pendant {temps_restant} minute(s)."
        )

def enregistrer_echec_ip(ip: str) -> int:
    maintenant = datetime.datetime.utcnow()
    tentatives_echouees.setdefault(ip, []).append(maintenant)
    return len(tentatives_echouees[ip])

def reinitialiser_ip(ip: str) -> None:
    if ip in tentatives_echouees:
        del tentatives_echouees[ip]

# --- SÉCURITÉ : AUTHENTIFICATION HTTP BASIC + ANTI TIMING-ATTACK + ANTI FORCE BRUTE ---
def verifier_admin(
    request: Request,
    credentials: HTTPBasicCredentials = Depends(security)
) -> str:
    client_ip = get_client_ip(request)
    
    # 1. Vérifier si l'IP est déjà bloquée avant même de tester le mot de passe
    verifier_blocage_ip(client_ip)

    admin_user = os.getenv("ADMIN_USERNAME", "admin")
    admin_pass = os.getenv("ADMIN_PASSWORD", "Banque2Sang@2026!")

    is_user_ok = secrets.compare_digest(
        credentials.username.encode("utf-8"), admin_user.encode("utf-8")
    )
    is_pass_ok = secrets.compare_digest(
        credentials.password.encode("utf-8"), admin_pass.encode("utf-8")
    )

    if not (is_user_ok and is_pass_ok):
        nb_echecs = enregistrer_echec_ip(client_ip)
        restantes = max(0, MAX_TENTATIVES - nb_echecs)
        logger.warning(
            f"[ALERTE SÉCURITÉ] Échec connexion admin depuis {client_ip} "
            f"(utilisateur='{credentials.username}', tentative {nb_echecs}/{MAX_TENTATIVES})"
        )
        if restantes == 0:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail=f"Compte temporairement verrouillé. IP bloquée pendant {DUREE_BLOCAGE_MINUTES} minutes."
            )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Identifiants incorrects ({restantes} tentative(s) restante(s) avant blocage)",
            headers={"WWW-Authenticate": "Basic"},
        )

    # Connexion réussie : remise à zéro du compteur pour cette IP
    reinitialiser_ip(client_ip)
    return credentials.username

def get_db_session():
    from main import SessionLocal
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# --- TABLEAU DE BORD WEB SÉCURISÉ ---
@router.get("", response_class=HTMLResponse)
def dashboard_admin(
    request: Request,
    admin: str = Depends(verifier_admin),
    db: Session = Depends(get_db_session)
):
    donneurs = db.query(User).filter(User.role == "DONNEUR").order_by(User.cree_le.desc()).all()
    demandeurs = db.query(User).filter(User.role == "DEMANDEUR").order_by(User.cree_le.desc()).all()
    alertes = db.query(AlerteSOS).order_by(AlerteSOS.cree_le.desc()).all()
    total_convs = db.query(Conversation).count()
    total_msgs = db.query(Message).count()

    dispos_count = sum(1 for d in donneurs if d.est_disponible)

    # Répartition par groupe sanguin
    groupes = ["O+", "O-", "A+", "A-", "B+", "B-", "AB+", "AB-"]
    stats_groupes_html = ""
    for g in groupes:
        cnt = sum(1 for d in donneurs if d.groupe_sanguin == g and d.est_disponible)
        stats_groupes_html += f"""
        <div class="group-badge">
            <span class="g-name">{g}</span>
            <span class="g-count">{cnt} dispo</span>
        </div>
        """

    # Lignes du tableau des Donneurs
    rows_donneurs = ""
    for d in donneurs:
        statut_badge = (
            '<span class="badge badge-green">Disponible</span>'
            if d.est_disponible
            else '<span class="badge badge-gray">Indisponible / Récup.</span>'
        )
        nom_complet = html.escape(f"{d.prenom} {d.nom}")
        tel_safe = html.escape(d.telephone or "")
        loc_safe = html.escape(f"{d.pays or ''} - {d.ville or ''} ({d.quartier or ''})")
        grp_safe = html.escape(d.groupe_sanguin or "-")

        rows_donneurs += f"""
        <tr>
            <td><strong>{nom_complet}</strong></td>
            <td><span class="blood-pill">{grp_safe}</span></td>
            <td>{tel_safe}</td>
            <td>{loc_safe}</td>
            <td>{statut_badge}</td>
            <td class="actions-cell">
                <form method="post" action="/admin/donors/{d.id}/toggle" style="display:inline;">
                    <button type="submit" class="btn btn-sm btn-teal">Basculer statut</button>
                </form>
                <form method="post" action="/admin/users/{d.id}/delete" style="display:inline;" onsubmit="return confirm('Supprimer définitivement ce donneur ?');">
                    <button type="submit" class="btn btn-sm btn-danger">Supprimer</button>
                </form>
            </td>
        </tr>
        """

    if not rows_donneurs:
        rows_donneurs = '<tr><td colspan="6" style="text-align:center;color:#666;">Aucun donneur enregistré.</td></tr>'

    # Lignes du tableau des Alertes SOS
    rows_sos = ""
    for a in alertes:
        dem_safe = html.escape(a.demandeur_nom)
        tel_safe = html.escape(a.telephone_contact)
        grp_safe = html.escape(a.groupe_sanguin)
        lieu_safe = html.escape(f"{a.ville} — {a.hopital}")
        date_str = a.cree_le.strftime("%d/%m/%Y %H:%M") if a.cree_le else ""

        rows_sos += f"""
        <tr>
            <td><span class="blood-pill">{grp_safe}</span></td>
            <td><strong>{lieu_safe}</strong></td>
            <td>{dem_safe} ({tel_safe})</td>
            <td>{date_str}</td>
            <td>
                <form method="post" action="/admin/sos/{a.id}/delete" onsubmit="return confirm('Clôturer et supprimer cette alerte SOS ?');">
                    <button type="submit" class="btn btn-sm btn-danger">Clôturer SOS</button>
                </form>
            </td>
        </tr>
        """

    if not rows_sos:
        rows_sos = '<tr><td colspan="5" style="text-align:center;color:#666;">Aucune alerte SOS active.</td></tr>'

    # Lignes du tableau des Demandeurs récents
    rows_demandeurs = ""
    for req_u in demandeurs[:20]:
        nom_safe = html.escape(f"{req_u.prenom} {req_u.nom}")
        tel_safe = html.escape(req_u.telephone or "")
        motif_safe = html.escape(req_u.motif_urgence or "Non précisé")
        rows_demandeurs += f"""
        <tr>
            <td>{nom_safe}</td>
            <td>{tel_safe}</td>
            <td>{motif_safe}</td>
            <td>
                <form method="post" action="/admin/users/{req_u.id}/delete" onsubmit="return confirm('Supprimer ce demandeur ?');">
                    <button type="submit" class="btn btn-sm btn-danger">Supprimer</button>
                </form>
            </td>
        </tr>
        """

    if not rows_demandeurs:
        rows_demandeurs = '<tr><td colspan="4" style="text-align:center;color:#666;">Aucun demandeur enregistré.</td></tr>'

    page_html = f"""<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Banque2Sang — Administration Sécurisée</title>
    <style>
        :root {{
            --crimson: #D32F2F;
            --teal: #0F766E;
            --bg: #F4F6F9;
            --card: #FFFFFF;
            --text: #1F2937;
        }}
        * {{ box-sizing: border-box; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }}
        body {{ margin: 0; background: var(--bg); color: var(--text); }}
        header {{
            background: linear-gradient(135deg, var(--crimson), #991B1B);
            color: white;
            padding: 18px 28px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            flex-wrap: wrap;
            gap: 10px;
            box-shadow: 0 2px 8px rgba(0,0,0,0.15);
        }}
        header h1 {{ margin: 0; font-size: 22px; }}
        .admin-tag {{ background: rgba(255,255,255,0.2); padding: 6px 12px; border-radius: 20px; font-size: 13px; }}
        .container {{ max-width: 1200px; margin: 24px auto; padding: 0 16px; }}
        .kpi-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }}
        .kpi-card {{
            background: var(--card);
            padding: 18px;
            border-radius: 10px;
            box-shadow: 0 1px 4px rgba(0,0,0,0.08);
            border-left: 5px solid var(--teal);
        }}
        .kpi-card.red {{ border-left-color: var(--crimson); }}
        .kpi-title {{ font-size: 13px; color: #6B7280; text-transform: uppercase; font-weight: 600; }}
        .kpi-value {{ font-size: 28px; font-weight: 800; margin-top: 6px; }}
        .groups-bar {{
            display: flex;
            flex-wrap: wrap;
            gap: 10px;
            margin-bottom: 24px;
            background: var(--card);
            padding: 14px;
            border-radius: 10px;
            box-shadow: 0 1px 4px rgba(0,0,0,0.08);
        }}
        .group-badge {{
            background: #FEF2F2;
            border: 1px solid #FECACA;
            padding: 8px 14px;
            border-radius: 8px;
            text-align: center;
            min-width: 85px;
        }}
        .g-name {{ display: block; font-weight: 800; color: var(--crimson); font-size: 16px; }}
        .g-count {{ font-size: 12px; color: #4B5563; }}
        .section {{
            background: var(--card);
            border-radius: 10px;
            padding: 20px;
            margin-bottom: 24px;
            box-shadow: 0 1px 4px rgba(0,0,0,0.08);
            overflow-x: auto;
        }}
        .section h2 {{ margin-top: 0; font-size: 18px; color: var(--teal); border-bottom: 1px solid #E5E7EB; padding-bottom: 10px; }}
        .section.sos h2 {{ color: var(--crimson); }}
        table {{ width: 100%; border-collapse: collapse; font-size: 14px; }}
        th, td {{ padding: 12px 10px; text-align: left; border-bottom: 1px solid #E5E7EB; }}
        th {{ background: #F9FAFB; font-weight: 700; color: #374151; }}
        .blood-pill {{
            background: var(--crimson);
            color: white;
            padding: 4px 10px;
            border-radius: 14px;
            font-weight: 700;
            font-size: 12px;
        }}
        .badge {{ padding: 4px 10px; border-radius: 12px; font-size: 12px; font-weight: 600; }}
        .badge-green {{ background: #D1FAE5; color: #065F46; }}
        .badge-gray {{ background: #E5E7EB; color: #374151; }}
        .btn {{ border: none; border-radius: 6px; cursor: pointer; font-weight: 600; }}
        .btn-sm {{ padding: 6px 10px; font-size: 12px; margin-right: 4px; }}
        .btn-teal {{ background: var(--teal); color: white; }}
        .btn-danger {{ background: #DC2626; color: white; }}
        .btn:hover {{ opacity: 0.9; }}
    </style>
</head>
<body>
    <header>
        <h1>🩸 Banque2Sang — Tableau de Bord Administrateur</h1>
        <span class="admin-tag">Connecté : {html.escape(admin)} • Anti-Force Brute Actif</span>
    </header>

    <div class="container">
        <div class="kpi-grid">
            <div class="kpi-card">
                <div class="kpi-title">Donneurs Inscrits</div>
                <div class="kpi-value">{len(donneurs)}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-title">Donneurs Disponibles</div>
                <div class="kpi-value" style="color:var(--teal);">{dispos_count}</div>
            </div>
            <div class="kpi-card red">
                <div class="kpi-title">Alertes SOS Actives</div>
                <div class="kpi-value" style="color:var(--crimson);">{len(alertes)}</div>
            </div>
            <div class="kpi-card">
                <div class="kpi-title">Conversations / Messages</div>
                <div class="kpi-value">{total_convs} / {total_msgs}</div>
            </div>
        </div>

        <div class="groups-bar">
            {stats_groupes_html}
        </div>

        <div class="section sos">
            <h2>🚨 Alertes SOS Urgences en cours</h2>
            <table>
                <thead>
                    <tr>
                        <th>Groupe</th>
                        <th>Ville & Hôpital</th>
                        <th>Demandeur & Contact</th>
                        <th>Date</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>{rows_sos}</tbody>
            </table>
        </div>

        <div class="section">
            <h2>🩺 Gestion des Donneurs Volontaires (Numéros complets visibles par l'admin)</h2>
            <table>
                <thead>
                    <tr>
                        <th>Nom & Prénom</th>
                        <th>Groupe</th>
                        <th>Téléphone Réel</th>
                        <th>Localisation</th>
                        <th>Statut</th>
                        <th>Actions</th>
                    </tr>
                </thead>
                <tbody>{rows_donneurs}</tbody>
            </table>
        </div>

        <div class="section">
            <h2>🏥 Historique des Demandeurs Récents</h2>
            <table>
                <thead>
                    <tr>
                        <th>Nom & Prénom</th>
                        <th>Téléphone</th>
                        <th>Hôpital / Motif d'urgence</th>
                        <th>Action</th>
                    </tr>
                </thead>
                <tbody>{rows_demandeurs}</tbody>
            </table>
        </div>
    </div>
</body>
</html>
"""
    return HTMLResponse(content=page_html)

# --- ACTIONS DE MODÉRATION ---
@router.post("/donors/{user_id}/toggle")
def toggle_donor_status(
    user_id: str,
    admin: str = Depends(verifier_admin),
    db: Session = Depends(get_db_session)
):
    user = db.query(User).filter(User.id == user_id).first()
    if user:
        user.est_disponible = not user.est_disponible
        if user.est_disponible:
            user.dernier_don_le = None
        db.commit()
        logger.info(f"[ADMIN {admin}] Statut modifié pour donneur {user_id} -> {user.est_disponible}")
    return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)

@router.post("/users/{user_id}/delete")
def delete_user(
    user_id: str,
    admin: str = Depends(verifier_admin),
    db: Session = Depends(get_db_session)
):
    user = db.query(User).filter(User.id == user_id).first()
    if user:
        db.delete(user)
        db.commit()
        logger.info(f"[ADMIN {admin}] Utilisateur supprimé : {user_id}")
    return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)

@router.post("/sos/{sos_id}/delete")
def delete_sos(
    sos_id: str,
    admin: str = Depends(verifier_admin),
    db: Session = Depends(get_db_session)
):
    alerte = db.query(AlerteSOS).filter(AlerteSOS.id == sos_id).first()
    if alerte:
        db.delete(alerte)
        db.commit()
        logger.info(f"[ADMIN {admin}] Alerte SOS clôturée : {sos_id}")
    return RedirectResponse(url="/admin", status_code=status.HTTP_303_SEE_OTHER)
