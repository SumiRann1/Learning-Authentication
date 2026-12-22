from pydantic import Field

from app.auth.state import Input


class NoteInput(Input):
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(default="", max_length=4000)
