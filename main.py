import os
import random
import datetime
from typing import Optional, Dict, List
from fastapi import FastAPI, Depends, HTTPException, WebSocket, WebSocketDisconnect, Header
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker, Session
from pydantic import BaseModel
from passlib.context import CryptContext
from jose import jwt, JWTError
from models import Base, User, Conversation, CodeOTP, Message, AlerteSOS

DATABASE_URL = os.getenv("DATABASE_URL", "sqlite:///./banque2sang.db")
if DATABASE_URL.startswith("postgres://"):
    DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)

connect_args = {"check_same_thread": False} if "sqlite" in DATABASE_URL else {}
engine = create_engine(
    DATABASE_URL,
    connect_args=connect_args,
    pool_pre_ping=True,
    pool_recycle=300
)

SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base.metadata.create_all(bind=engine)

SECRET_KEY = os.getenv("JWT_SECRET", "banque2sang_secret_key_v6_tchad")
ALGORITHM = "HS256"
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

app = FastAPI(title="API banque2sang v6.0")
from admin import router as admin_router
app.include_router(admin_router)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

COMPATIBILITE_SANG = {
    "O-": ["O-"],
    "O+": ["O-", "O+"],
    "A-": ["O-", "A-"],
    "A+": ["O-", "O+", "A-", "A+"],
    "B-": ["O-", "B-"],
    "B+": ["O-", "O+", "B-", "B+"],
    "AB-": ["O-", "A-", "B-", "AB-"],
    "AB+": ["O-", "O+", "A-", "A+", "B-", "B+", "AB-", "AB+"],
}

def masquer_telephone(tel: str) -> str:
    clean = tel.strip()
    if len(clean) < 6:
        return "•• ••"
    return f"{clean[:6]} •• •• {clean[-2:]}"

def verifier_recuperation_56_jours(user: User, db: Session):
    if user.dernier_don_le:
        jours_ecoules = (datetime.datetime.utcnow() - user.dernier_don_le).days
        if jours_ecoules < 56:
            return False, 56 - jours_ecoules
        elif not user.est_disponible:
            user.est_disponible = True
            db.commit()
    return user.est_disponible, 0

def creer_token(user_id: str, role: str) -> str:
    payload = {"sub": user_id, "role": role, "exp": datetime.datetime.utcnow() + datetime.timedelta(days=30)}
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)

def get_current_user(authorization: Optional[str] = Header(None), db: Session = Depends(get_db)) -> User:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(status_code=401, detail="Token manquant")
    token = authorization.split(" ")[1]
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user = db.query(User).filter(User.id == payload.get("sub")).first()
        if not user:
            raise HTTPException(status_code=401, detail="Utilisateur introuvable")
        return user
    except JWTError:
        raise HTTPException(status_code=401, detail="Token invalide")

class DonorRegister(BaseModel):
    nom: str
    prenom: str
    telephone: str
    mot_de_passe: str
    pays: str = "Tchad"
    ville: str
    quartier: str
    groupe_sanguin: str

class ProfileUpdate(BaseModel):
    nom: str
    prenom: str
    pays: str
    ville: str
    quartier: str
    groupe_sanguin: str

class RequesterRegister(BaseModel):
    nom: str
    prenom: str
    telephone: str
    motif_urgence: str
    donneur_id: str

class LoginRequest(BaseModel):
    telephone: str
    mot_de_passe: str

class ForgotPasswordReq(BaseModel):
    telephone: str

class ResetPasswordReq(BaseModel):
    telephone: str
    code: str
    nouveau_mot_de_passe: str

class AvailabilityUpdate(BaseModel):
    est_disponible: bool

class SOSCreate(BaseModel):
    demandeur_nom: str
    telephone_contact: str
    groupe_sanguin: str
    ville: str
    hopital: str

@app.get("/api/v1/donors")
def get_donors(
    groupe: Optional[str] = None,
    ville: Optional[str] = None,
    quartier: Optional[str] = None,
    inclure_compatibles: bool = False,
    db: Session = Depends(get_db)
):
    query = db.query(User).filter(User.role == "DONNEUR")
    if groupe and groupe != "Tous":
        if inclure_compatibles and groupe in COMPATIBILITE_SANG:
            query = query.filter(User.groupe_sanguin.in_(COMPATIBILITE_SANG[groupe]))
        else:
            query = query.filter(User.groupe_sanguin == groupe)
    if ville:
        query = query.filter(User.ville.ilike(f"%{ville}%"))
    if quartier:
        query = query.filter(User.quartier.ilike(f"%{quartier}%"))

    resultats = []
    for d in query.all():
        dispo, _ = verifier_recuperation_56_jours(d, db)
        if dispo:
            resultats.append({
                "id": d.id,
                "nom": d.nom,
                "prenom": d.prenom,
                "telephone_masque": masquer_telephone(d.telephone),
                "pays": d.pays,
                "ville": d.ville,
                "quartier": d.quartier,
                "groupe_sanguin": d.groupe_sanguin,
                "est_disponible": True,
            })
    return resultats

@app.post("/api/v1/auth/register-donor")
def register_donor(data: DonorRegister, db: Session = Depends(get_db)):
    if db.query(User).filter(User.telephone == data.telephone).first():
        raise HTTPException(status_code=400, detail="Ce numéro est déjà enregistré.")
    user = User(
        role="DONNEUR", nom=data.nom, prenom=data.prenom, telephone=data.telephone,
        pays=data.pays, ville=data.ville, quartier=data.quartier,
        groupe_sanguin=data.groupe_sanguin, mot_de_passe_hash=pwd_context.hash(data.mot_de_passe)
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return {
        "access_token": creer_token(user.id, "DONNEUR"),
        "user": {
            "id": user.id, "role": "DONNEUR", "nom": user.nom, "prenom": user.prenom,
            "telephone": user.telephone, "pays": user.pays, "ville": user.ville,
            "quartier": user.quartier, "groupe_sanguin": user.groupe_sanguin,
            "est_disponible": user.est_disponible, "jours_recuperation": 0
        }
    }

@app.put("/api/v1/users/profile")
def update_profile(data: ProfileUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    user.nom = data.nom
    user.prenom = data.prenom
    user.pays = data.pays
    user.ville = data.ville
    user.quartier = data.quartier
    user.groupe_sanguin = data.groupe_sanguin
    db.commit()
    db.refresh(user)
    _, jours = verifier_recuperation_56_jours(user, db)
    return {
        "id": user.id, "role": user.role, "nom": user.nom, "prenom": user.prenom,
        "telephone": user.telephone, "pays": user.pays, "ville": user.ville,
        "quartier": user.quartier, "groupe_sanguin": user.groupe_sanguin,
        "est_disponible": user.est_disponible, "jours_recuperation": jours
    }

@app.post("/api/v1/users/record-donation")
def record_donation(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    user.dernier_don_le = datetime.datetime.utcnow()
    user.est_disponible = False
    db.commit()
    return {"est_disponible": False, "jours_recuperation": 56}

@app.post("/api/v1/auth/register-requester")
def register_requester(data: RequesterRegister, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.telephone == data.telephone).first()
    if not user:
        user = User(role="DEMANDEUR", nom=data.nom, prenom=data.prenom, telephone=data.telephone, motif_urgence=data.motif_urgence)
        db.add(user)
        db.commit()
        db.refresh(user)
    conv = db.query(Conversation).filter(Conversation.demandeur_id == user.id, Conversation.donneur_id == data.donneur_id).first()
    if not conv:
        conv = Conversation(demandeur_id=user.id, donneur_id=data.donneur_id)
        db.add(conv)
        db.commit()
        db.refresh(conv)
    return {"access_token": creer_token(user.id, user.role), "user_id": user.id, "conversation_id": conv.id}

@app.post("/api/v1/auth/login")
def login(data: LoginRequest, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.telephone == data.telephone).first()
    if not user or not user.mot_de_passe_hash or not pwd_context.verify(data.mot_de_passe, user.mot_de_passe_hash):
        raise HTTPException(status_code=401, detail="Identifiants incorrects")
    dispo, jours = verifier_recuperation_56_jours(user, db)
    return {
        "access_token": creer_token(user.id, user.role),
        "user": {
            "id": user.id, "role": user.role, "nom": user.nom, "prenom": user.prenom,
            "telephone": user.telephone, "pays": user.pays, "ville": user.ville,
            "quartier": user.quartier, "groupe_sanguin": user.groupe_sanguin,
            "est_disponible": dispo, "jours_recuperation": jours
        }
    }

@app.post("/api/v1/auth/forgot-password")
def forgot_password(data: ForgotPasswordReq, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.telephone == data.telephone).first()
    if not user:
        raise HTTPException(status_code=404, detail="Numéro introuvable")
    code = str(random.randint(1000, 9999))
    otp = CodeOTP(utilisateur_id=user.id, code_hash=pwd_context.hash(code), expire_le=datetime.datetime.utcnow() + datetime.timedelta(minutes=15))
    db.add(otp)
    db.commit()
    print(f"[SMS OTP -> {user.telephone}] Code banque2sang : {code}")
    return {"message": "Code OTP envoyé par SMS"}

@app.post("/api/v1/auth/reset-password")
def reset_password(data: ResetPasswordReq, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.telephone == data.telephone).first()
    if not user:
        raise HTTPException(status_code=404, detail="Utilisateur introuvable")
    otp = db.query(CodeOTP).filter(CodeOTP.utilisateur_id == user.id, CodeOTP.utilise == False).order_by(CodeOTP.expire_le.desc()).first()
    if not otp or otp.expire_le < datetime.datetime.utcnow() or not pwd_context.verify(data.code, otp.code_hash):
        raise HTTPException(status_code=400, detail="Code OTP invalide ou expiré")
    user.mot_de_passe_hash = pwd_context.hash(data.nouveau_mot_de_passe)
    otp.utilise = True
    db.commit()
    return {"message": "Mot de passe modifié"}

@app.patch("/api/v1/users/availability")
def update_availability(data: AvailabilityUpdate, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    _, jours = verifier_recuperation_56_jours(user, db)
    if jours > 0 and data.est_disponible:
        raise HTTPException(status_code=400, detail=f"En récupération médicale ({jours} jours restants)")
    user.est_disponible = data.est_disponible
    db.commit()
    return {"est_disponible": user.est_disponible}

@app.patch("/api/v1/conversations/{conv_id}/share-phone")
def share_phone(conv_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    conv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not conv or conv.donneur_id != user.id:
        raise HTTPException(status_code=403, detail="Action non autorisée")
    conv.telephone_donneur_partage = True
    db.commit()
    return {"telephone_partage": True, "telephone_reel": user.telephone}
@app.get("/api/v1/my-conversations")
def get_my_conversations(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    convs = db.query(Conversation).filter(Conversation.donneur_id == user.id).order_by(Conversation.cree_le.desc()).all()
    resultat = []
    for c in convs:
        demandeur = db.query(User).filter(User.id == c.demandeur_id).first()
        dernier_msg = db.query(Message).filter(Message.conversation_id == c.id).order_by(Message.envoye_le.desc()).first()
        if demandeur:
            resultat.append({
                "conversation_id": c.id,
                "demandeur_nom": f"{demandeur.prenom} {demandeur.nom}",
                "motif_urgence": demandeur.motif_urgence or "Urgence médicale",
                "dernier_message": dernier_msg.contenu if dernier_msg else "Nouvelle demande de contact",
                "telephone_partage": c.telephone_donneur_partage
            })
    return resultat

@app.get("/api/v1/conversations/{conv_id}")
def get_conversation_details(conv_id: str, db: Session = Depends(get_db)):
    conv = db.query(Conversation).filter(Conversation.id == conv_id).first()
    if not conv:
        raise HTTPException(status_code=404, detail="Conversation introuvable")
    donneur = db.query(User).filter(User.id == conv.donneur_id).first()
    msgs = db.query(Message).filter(Message.conversation_id == conv_id).order_by(Message.envoye_le.asc()).all()
    return {
        "id": conv.id,
        "telephone_partage": conv.telephone_donneur_partage,
        "telephone_donneur": donneur.telephone if conv.telephone_donneur_partage else masquer_telephone(donneur.telephone),
        "messages": [{"expediteur_id": m.expediteur_id, "contenu": m.contenu} for m in msgs]
    }

@app.post("/api/v1/sos")
def create_sos(data: SOSCreate, db: Session = Depends(get_db)):
    alerte = AlerteSOS(**data.dict())
    db.add(alerte)
    db.commit()
    db.refresh(alerte)
    return {"id": alerte.id, "message": "Alerte SOS diffusée"}

@app.get("/api/v1/sos")
def list_sos(db: Session = Depends(get_db)):
    alertes = db.query(AlerteSOS).order_by(AlerteSOS.cree_le.desc()).limit(20).all()
    return [
        {
            "id": a.id, "demandeur_nom": a.demandeur_nom,
            "telephone_contact": a.telephone_contact,
            "groupe_sanguin": a.groupe_sanguin,
            "ville": a.ville, "hopital": a.hopital
        } for a in alertes
    ]

class ConnectionManager:
    def __init__(self):
        self.rooms: Dict[str, List[WebSocket]] = {}

    async def connect(self, conv_id: str, ws: WebSocket):
        await ws.accept()
        self.rooms.setdefault(conv_id, []).append(ws)

    def disconnect(self, conv_id: str, ws: WebSocket):
        if conv_id in self.rooms and ws in self.rooms[conv_id]:
            self.rooms[conv_id].remove(ws)

    async def broadcast(self, conv_id: str, data: dict):
        for ws in self.rooms.get(conv_id, []):
            await ws.send_json(data)

manager = ConnectionManager()

class MessageCreate(BaseModel):
    expediteur_id: str
    contenu: str

@app.post("/api/v1/conversations/{conv_id}/messages")
async def post_message_http(conv_id: str, data: MessageCreate):
    db = SessionLocal()
    try:
        msg = Message(conversation_id=conv_id, expediteur_id=data.expediteur_id, contenu=data.contenu)
        db.add(msg)
        db.commit()
    finally:
        db.close()
    payload = {"expediteur_id": data.expediteur_id, "contenu": data.contenu}
    await manager.broadcast(conv_id, payload)
    return payload

@app.websocket("/ws/chat/{conv_id}")
async def websocket_chat(ws: WebSocket, conv_id: str, db: Session = Depends(get_db)):
    await manager.connect(conv_id, ws)
    try:
        while True:
            payload = await ws.receive_json()
            msg = Message(conversation_id=conv_id, expediteur_id=payload["expediteur_id"], contenu=payload["contenu"])
            db.add(msg)
            db.commit()
            await manager.broadcast(conv_id, payload)
    except WebSocketDisconnect:
        manager.disconnect(conv_id, ws)
