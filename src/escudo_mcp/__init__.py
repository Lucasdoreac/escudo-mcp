"""Pacote escudo-mcp."""

from .cli import auditar_caminho
from .modelos import Achado, RelatorioAuditoria, Severidade

__all__ = ["Achado", "RelatorioAuditoria", "Severidade", "auditar_caminho"]
