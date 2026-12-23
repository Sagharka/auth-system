from fastapi import FastAPI

from app.database import Base, engine
from app.routers import auth, users

# The routers import app.models, so the User table is already registered on Base
Base.metadata.create_all(bind=engine)

app = FastAPI(title="Authentication System")

app.include_router(auth.router, prefix="/auth")
app.include_router(users.router)
