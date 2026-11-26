from app.routers.dashboard import router as dashboard_router
from app.routers.analyses import router as analyses_router
from app.routers.chat import router as chat_router
from app.routers.reports import router as reports_router
from app.routers.analyzer import router as analyzer_router

__all__ = [
    "dashboard_router",
    "analyses_router",
    "chat_router",
    "reports_router",
    "analyzer_router",
]
