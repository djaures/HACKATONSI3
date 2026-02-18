
import os
from datetime import datetime, timedelta
from jose import jwt, JWTError

# Utilise une variable d'environnement pour le secret si disponible
SECRET_KEY = os.getenv("AI4BMI_SECRET_KEY", "AI4BMI_SUPER_SECRET_KEY")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

def create_access_token(data: dict):
    to_encode = data.copy()

    expire = datetime.utcnow() + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)

    to_encode.update({"exp": expire})

    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)

    return encoded_jwt


def verify_token(token: str, return_payload: bool = False):
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        username: str = payload.get("sub")
        exp = payload.get("exp")
        if username is None or exp is None:
            return None
        if datetime.utcnow().timestamp() > exp:
            return None
        return payload if return_payload else username
    except JWTError:
        return None

