from datetime import datetime
from typing import Optional
from pydantic import BaseModel, ConfigDict, Field

class ChatMessageCreate(BaseModel):
    user_message: str = Field(..., min_length=1, description="User question or prompt")
    context_analysis_id: Optional[int] = Field(None, description="Optional associated analysis ID for context")

class ChatMessageResponse(BaseModel):
    id: int
    user_message: str
    assistant_message: str
    context_analysis_id: Optional[int] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
