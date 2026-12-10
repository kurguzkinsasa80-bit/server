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
