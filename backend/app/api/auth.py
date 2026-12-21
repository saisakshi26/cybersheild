
from typing import Annotated

import jwt
from fastapi import APIRouter, Depends, Header, HTTPException, Response, Cookie, status
from fastapi.security import OAuth2PasswordRequestForm
from jwt.exceptions import InvalidTokenError
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import get_db
from app.models.user import User
from app.schemas.user import UserRegister, UserLogin, UserResponse
from app.core.rate_limit import RateLimiter
from app.core.security import (
    hash_password,
    verify_password,
    create_access_token,
    JWT_SECRET_KEY,
    JWT_ALGORITHM,
    TOKEN_EXPIRE_MINUTES,
)

router = APIRouter(prefix="/api/auth", tags=["Authentication"])
auth_rate_limit = RateLimiter(max_requests=30, window_seconds=60)


@router.post("/register", response_model=UserResponse, status_code=201, dependencies=[Depends(auth_rate_limit)])
def register_user(
    user_data: UserRegister,
    db: Annotated[Session, Depends(get_db)]
):
    email = user_data.email.lower()

    existing_user = db.scalar(
        select(User).where(
            (User.email == email) |
            (User.username == user_data.username)
        )
    )

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Email or username is already registered."
        )

    user = User(
        username=user_data.username,
        email=email,
        hashed_password=hash_password(user_data.password)
    )

    try:
        db.add(user)
        db.commit()
        db.refresh(user)
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            status_code=409,
            detail="Email or username is already registered."
        )

    return user


def _authenticate_user(email_input: str, password: str, db: Session) -> User:
    email = email_input.lower()
    user = db.scalar(select(User).where(User.email == email))

    if not user or not verify_password(password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect email or password."
        )

    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This account is inactive."
        )

    return user


@router.post("/login", dependencies=[Depends(auth_rate_limit)])
def login_user(
    response: Response,
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    db: Annotated[Session, Depends(get_db)]
):
    user = _authenticate_user(form_data.username, form_data.password, db)
    token = create_access_token(user.id)

    response.set_cookie(
        key="access_token",
        value=token,
        httponly=True,
        secure=False,  # Local development only. Enable HTTPS and Secure in production.
        samesite="lax",
        max_age=TOKEN_EXPIRE_MINUTES * 60,
        path="/",
    )

    return {
        "message": "Login successful",
        "expires_in_minutes": TOKEN_EXPIRE_MINUTES
    }


@router.post("/token", dependencies=[Depends(auth_rate_limit)])
def login_for_client_token(
    form_data: Annotated[OAuth2PasswordRequestForm, Depends()],
    db: Annotated[Session, Depends(get_db)]
):
    """Issue a Bearer JWT for extension and mobile clients."""
    user = _authenticate_user(form_data.username, form_data.password, db)
    token = create_access_token(user.id)
    return {
        "access_token": token,
        "token_type": "bearer",
        "expires_in_minutes": TOKEN_EXPIRE_MINUTES,
    }


@router.post("/logout")
def logout_user(response: Response):
    response.delete_cookie(
        key="access_token",
        httponly=True,
        secure=False,
        samesite="lax",
        path="/",
    )

    return {"message": "Logged out successfully"}


def get_current_user(
    access_token: Annotated[str | None, Cookie()] = None,
    authorization: Annotated[str | None, Header()] = None,
    db: Session = Depends(get_db)
):
    credentials_error = HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Please log in to access this resource."
    )

    token = access_token
    if not token and authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()

    if not token:
        raise credentials_error

    try:
        payload = jwt.decode(
            token,
            JWT_SECRET_KEY,
            algorithms=[JWT_ALGORITHM]
        )

        user_id = payload.get("sub")

        if not user_id:
            raise credentials_error

        user = db.get(User, int(user_id))

    except (InvalidTokenError, ValueError, TypeError):
        raise credentials_error

    if not user or not user.is_active:
        raise credentials_error

    return user


@router.get("/me", response_model=UserResponse)
def get_my_account(
    current_user: Annotated[User, Depends(get_current_user)]
):
    return current_user
