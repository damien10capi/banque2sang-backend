import uuid
import datetime
from sqlalchemy import Column, String, Boolean, DateTime, ForeignKey, Text
from sqlalchemy.ext.declarative import declarative_base

Base = declarative_base()

class User(Base):
    __tablename__ = "utilisateurs"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    role = Column(String(20), nullable=False, default="DONNEUR")
    nom = Column(String(100), nullable=False)
    prenom = Column(String(100), nullable=False)
    telephone = Column(String(25), unique=True, index=True, nullable=False)
    pays = Column(String(80), default="Tchad")
    ville = Column(String(80), nullable=True)
    quartier = Column(String(100), nullable=True)
    groupe_sanguin = Column(String(5), index=True, nullable=True)
    est_disponible = Column(Boolean, default=True)
    dernier_don_le = Column(DateTime, nullable=True)
    motif_urgence = Column(String(255), nullable=True)
    mot_de_passe_hash = Column(Text, nullable=True)
    fcm_token = Column(Text, nullable=True)
    cree_le = Column(DateTime, default=datetime.datetime.utcnow)

class Conversation(Base):
    __tablename__ = "conversations"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    demandeur_id = Column(String(36), ForeignKey("utilisateurs.id", ondelete="CASCADE"))
    donneur_id = Column(String(36), ForeignKey("utilisateurs.id", ondelete="CASCADE"))
    telephone_donneur_partage = Column(Boolean, default=False)
    cree_le = Column(DateTime, default=datetime.datetime.utcnow)

class CodeOTP(Base):
    __tablename__ = "codes_otp"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    utilisateur_id = Column(String(36), ForeignKey("utilisateurs.id", ondelete="CASCADE"))
    code_hash = Column(String(255), nullable=False)
    expire_le = Column(DateTime, nullable=False)
    utilise = Column(Boolean, default=False)

class Message(Base):
    __tablename__ = "messages"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    conversation_id = Column(String(36), ForeignKey("conversations.id", ondelete="CASCADE"))
    expediteur_id = Column(String(36), ForeignKey("utilisateurs.id", ondelete="CASCADE"))
    contenu = Column(Text, nullable=False)
    est_lu = Column(Boolean, default=False)
    envoye_le = Column(DateTime, default=datetime.datetime.utcnow)

class AlerteSOS(Base):
    __tablename__ = "alertes_sos"

    id = Column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    demandeur_nom = Column(String(150), nullable=False)
    telephone_contact = Column(String(25), nullable=False)
    groupe_sanguin = Column(String(5), nullable=False)
    ville = Column(String(80), nullable=False)
    hopital = Column(String(150), nullable=False)
    cree_le = Column(DateTime, default=datetime.datetime.utcnow)
