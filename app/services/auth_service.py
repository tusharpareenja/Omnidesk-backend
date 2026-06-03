import uuid

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.security import (
    create_access_token,
    create_token_pair,
    decode_token,
    hash_password,
    verify_password,
)
from app.models.user import User
from app.schemas.auth import LoginRequest, SignUpRequest


class AuthService:
    @staticmethod
    def get_user_by_email(db: Session, email: str) -> User | None:
        return db.query(User).filter(User.email == email).first()

    @staticmethod
    def get_user_by_id(db: Session, user_id: str) -> User | None:
        try:
            parsed_id = uuid.UUID(user_id)
        except ValueError:
            return None
        return db.query(User).filter(User.id == parsed_id).first()

    @staticmethod
    def sign_up(db: Session, payload: SignUpRequest) -> User:
        existing_user = AuthService.get_user_by_email(db, payload.email)
        if existing_user:
            raise ValueError("Email already registered")

        user = User(
            email=payload.email,
            hashed_password=hash_password(payload.password),
            full_name=payload.full_name,
        )
        db.add(user)
        db.commit()
        db.refresh(user)
        return user

    @staticmethod
    def login(db: Session, payload: LoginRequest) -> tuple[str, str]:
        user = AuthService.get_user_by_email(db, payload.email)
        if user is None or not verify_password(payload.password, user.hashed_password):
            raise ValueError("Invalid email or password")

        if not user.is_active:
            raise ValueError("Account is inactive")

        return create_token_pair(str(user.id))

    @staticmethod
    def refresh_access_token(db: Session, refresh_token: str) -> str:
        user_id = decode_token(refresh_token, expected_type="refresh")
        user = AuthService.get_user_by_id(db, user_id)
        if user is None:
            raise ValueError("User not found")

        if not user.is_active:
            raise ValueError("Account is inactive")

        return create_access_token(str(user.id))

    @staticmethod
    def access_token_expires_in() -> int:
        return settings.access_token_expire_minutes * 60
