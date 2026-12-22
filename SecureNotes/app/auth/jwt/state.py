from pydantic import Field

from app.auth.state import Input


class RefreshInput(Input):
    refresh_token: str = Field(min_length=43, max_length=43)
