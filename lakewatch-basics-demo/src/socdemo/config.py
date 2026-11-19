"""Where the demo lives in the workspace."""
from dataclasses import dataclass



@dataclass(frozen=True)
class DemoConfig:
    catalog: str
    schema: str
    volume: str = "raw"
    profile: str | None = None

    @property
    def volume_root(self) -> str:
        return f"/Volumes/{self.catalog}/{self.schema}/{self.volume}"
