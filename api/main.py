from contextlib import asynccontextmanager

from fastapi import FastAPI

from api.routes import router
from db.init_db import init_db


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    yield


app = FastAPI(lifespan=lifespan)
app.include_router(router)
