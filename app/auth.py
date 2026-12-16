"""認証（JWT の発行と検証）。教材用の最小実装。"""
import os
import secrets
import time

import jwt
from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

# 署名鍵の既定値が公開されたソースに書かれている（層2の欠陥）。
# 環境変数を設定しないまま起動すると、だれでも知っているこの値で署名・検証する。
# 弱い値・短い値を設定しても、起動時に拒否しない。
SECRET_KEY = os.environ.get("LAB_JWT_SECRET", "lab-default-secret")

ALGORITHM = "HS256"
TOKEN_TTL_SECONDS = 3600
OPERATOR_USER = os.environ.get("LAB_OPERATOR_USER", "lab-operator")
OPERATOR_PASSWORD = os.environ.get("LAB_OPERATOR_PASSWORD", "")

security = HTTPBearer(auto_error=False)


def check_password(username: str, password: str) -> bool:
    if not OPERATOR_PASSWORD:
        return False
    user_ok = secrets.compare_digest(username.encode("utf-8"), OPERATOR_USER.encode("utf-8"))
    pass_ok = secrets.compare_digest(password.encode("utf-8"), OPERATOR_PASSWORD.encode("utf-8"))
    return user_ok and pass_ok


def issue_token(subject: str) -> str:
    now = int(time.time())
    claims = {"sub": subject, "iat": now, "exp": now + TOKEN_TTL_SECONDS}
    return jwt.encode(claims, SECRET_KEY, algorithm=ALGORITHM)


def verify_token(token: str) -> dict | None:
    """署名と有効期限を確かめ、正しければクレームを、そうでなければ None を返す。"""
    try:
        return jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM], options={"require": ["exp", "sub"]})
    except jwt.PyJWTError:
        return None


async def token_dep(credentials: HTTPAuthorizationCredentials | None = Depends(security)) -> dict:
    """HTTP のエンドポイント用の依存関係（Authorization: Bearer <JWT>）。"""
    if credentials is None or not credentials.credentials:
        raise HTTPException(status_code=401, detail="authentication required", headers={"WWW-Authenticate": "Bearer"})
    claims = verify_token(credentials.credentials)
    if claims is None:
        raise HTTPException(status_code=401, detail="invalid token", headers={"WWW-Authenticate": "Bearer"})
    return claims
