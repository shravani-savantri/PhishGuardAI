from typing import List
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session
from app.core.database import get_db
from app.models.chat import ChatMessage
from app.schemas.chat import ChatMessageCreate, ChatMessageResponse
from app.services.chat_assistant import generate_security_response

router = APIRouter(prefix="/api/chat", tags=["AI Security Assistant"])

@router.get("", response_model=List[ChatMessageResponse])
def get_chat_history(db: Session = Depends(get_db)):
    """Retrieve full AI assistant conversation history."""
    return db.query(ChatMessage).order_by(ChatMessage.created_at.asc()).all()

@router.post("", response_model=ChatMessageResponse, status_code=status.HTTP_201_CREATED)
def send_chat_message(payload: ChatMessageCreate, db: Session = Depends(get_db)):
    """Submit a message to the AI Security Assistant and get a defensive response."""
    try:
        assistant_reply = generate_security_response(
            prompt=payload.user_message,
            db=db,
            context_analysis_id=payload.context_analysis_id
        )

        chat_entry = ChatMessage(
            user_message=payload.user_message,
            assistant_message=assistant_reply,
            context_analysis_id=payload.context_analysis_id
        )
        db.add(chat_entry)
        db.commit()
        db.refresh(chat_entry)
        return chat_entry
    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="The AI Security Assistant is temporarily unavailable. Please try again in a moment."
        )

@router.delete("/clear", status_code=status.HTTP_204_NO_CONTENT)
def clear_chat_history(db: Session = Depends(get_db)):
    """Reset the chat history."""
    db.query(ChatMessage).delete()
    db.commit()
    return None
