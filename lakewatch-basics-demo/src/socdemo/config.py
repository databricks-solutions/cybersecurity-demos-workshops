"""Where the demo lives in the workspace."""
from dataclasses import dataclass



@dataclass(frozen=True)
class DemoConfig:
    catalog: str
    schema: str
    volume: str = "raw"
    profile: str | None = None
    # True where the volume's storage has no file events: patch Lakewatch's ingestion notebooks to
    # directory listing and start the ingestion runs (socdemo/directory_listing.py)
    directory_listing: bool = False

    @property
    def volume_root(self) -> str:
        return f"/Volumes/{self.catalog}/{self.schema}/{self.volume}"
