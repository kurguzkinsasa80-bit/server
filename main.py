import os, time, psycopg2, hashlib, secrets
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives import serialization

DATABASE_URL = os.environ.get("DATABASE_URL", "postgresql://neondb_owner:npg_9xHEgpZyIu5d@ep-bold-star-bgbjw5zi-pooler.c-9.eu-central-1.aws.neon.tech/neondb?sslmode=require")

PRIV_PATH = "private.key"
PUB_PATH = "public.key"

def init_keys():
    if not os.path.exists(PRIV_PATH):
        k = Ed25519PrivateKey.generate()
        open(PRIV_PATH, "wb").write(k.private_bytes(
            serialization.Encoding.Raw,
            serialization.PrivateFormat.Raw,
            serialization.NoEncryption()))
        open(PUB_PATH, "wb").write(k.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw))

def db():
    conn = psycopg2.connect(DATABASE_URL, sslmode='require')
    cur = conn.cursor()
    
    cur.execute("""CREATE TABLE IF NOT EXISTS licenses(
        key_hash TEXT PRIMARY KEY, hwid TEXT,
        expires_at BIGINT, banned INTEGER DEFAULT 0, created_at BIGINT,
        user_id BIGINT)""")
        
    try:
        cur.execute("ALTER TABLE licenses ADD COLUMN user_id BIGINT")
        conn.commit()
    except psycopg2.errors.DuplicateColumn:
        conn.rollback() 
        
    cur.execute("""CREATE TABLE IF NOT EXISTS used_nonces(
        nonce TEXT PRIMARY KEY, ts BIGINT)""")
        
    cur.execute("""CREATE TABLE IF NOT EXISTS bot_settings(
        name TEXT PRIMARY KEY, value TEXT)""")
    cur.execute("INSERT INTO bot_settings (name, value) VALUES ('channel', '@powerchams') ON CONFLICT (name) DO NOTHING")
    
    conn.commit()
    return conn, cur

def load_priv():
    return Ed25519PrivateKey.from_private_bytes(open(PRIV_PATH, "rb").read())

init_keys()
app = FastAPI()

class VerifyReq(BaseModel):
    key: str
    hwid: str
    nonce: str

@app.post("/verify")
def verify(req: VerifyReq):
    conn, cur = db()
    kh = hashlib.sha256(req.key.encode()).hexdigest()
    
    # Добавили is_frozen в запрос
    cur.execute("SELECT hwid, expires_at, banned, is_frozen FROM licenses WHERE key_hash = %s", (kh,))
    row = cur.fetchone()
    
    if not row: 
        conn.close()
        raise HTTPException(401, "invalid")
        
    hwid, exp, banned, is_frozen = row # <--- РАСПАКОВКА
    
    if banned: 
        conn.close()
        raise HTTPException(403, "banned")
    
    # --- ПРОВЕРКА НА ЗАМОРОЗКУ ---
    if is_frozen:
        conn.close()
        raise HTTPException(403, "frozen")
    # ------------------------------
        
    now = int(time.time())
    if exp and exp < now: 
        conn.close()
        raise HTTPException(403, "expired")
        
    if hwid is None:
        cur.execute("UPDATE licenses SET hwid = %s WHERE key_hash = %s", (req.hwid, kh))
        conn.commit()
        hwid = req.hwid
    elif hwid != req.hwid:
        conn.close()
        raise HTTPException(403, "hwid_mismatch")

    cur.execute("SELECT 1 FROM used_nonces WHERE nonce = %s", (req.nonce,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(409, "replay")
        
    cur.execute("INSERT INTO used_nonces (nonce, ts) VALUES (%s, %s)", (req.nonce, now))
    cur.execute("DELETE FROM used_nonces WHERE ts < %s", (now - 86400,))
    conn.commit()

    tier = "VIP" if req.key.startswith("VIP-") else "FREE"

    payload = f"{req.hwid}|{exp or 0}|{now + 3600}|{req.nonce}|{tier}"
    sig = load_priv().sign(payload.encode()).hex()
    
    conn.close()
    return {"payload": payload, "sig": sig}
