from pydantic import BaseModel, Field


class FileChange(BaseModel):
    path: str
    change_type: str
    description: str | None = None


class Fix(BaseModel):
    fix_id: str

    package_id: str
    package: str

    from_version: str
    to_version: str

    files_changed: list[FileChange] = Field(default_factory=list)

    status: str