from app.auth.state import Input
from pydantic import Field


class RefreshInput(Input):
    refresh_token: str = Field(min_length=43, max_length=43)
