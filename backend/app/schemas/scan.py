
from datetime import datetime

from pydantic import BaseModel, ConfigDict


class ScanCreate(BaseModel):
    scan_type: str
    target: str


class ScanResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    scan_type: str
    target: str
    status: str
    result: dict | None
    created_at: datetime
