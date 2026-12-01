from typing import Protocol

from app.schemas import Component, ScanContext
from app.services.makefile_parser import parse_makefiles


class Analyzer(Protocol):
    name: str
    def analyze(self, ctx: ScanContext) -> list[Component]: ...
     

    
class MakefileAnalyzer:
    name = "makefile"
    def analyze(self, ctx: ScanContext) -> list[Component]:
        if ctx.build_system is None:
            return []
        return parse_makefiles(ctx.workspace_path, ctx.build_system)

ANALYZERS: list[Analyzer] = [MakefileAnalyzer()]
    