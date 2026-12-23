from fastapi import APIRouter, Depends

from app.auth import get_current_user
from app.models import User
from app.schemas import UserResponse

router = APIRouter(tags=["protected"])


@router.get("/me", response_model=UserResponse)
def read_me(current_user: User = Depends(get_current_user)):
    return current_user


@router.get("/dashboard")
def read_dashboard(current_user: User = Depends(get_current_user)):
    return {"message": f"Welcome to your dashboard, {current_user.username}!"}
