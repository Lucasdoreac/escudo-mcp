"""Modelos de dados do auditor escudo-mcp."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severidade(str, Enum):
    """Níveis de severidade ordenados do menor para o maior impacto."""

    BAIXA = "baixa"
    MEDIA = "media"
    ALTA = "alta"
    CRITICA = "critica"

    @property
    def peso(self) -> int:
        ordem = {
            Severidade.BAIXA: 1,
            Severidade.MEDIA: 2,
            Severidade.ALTA: 3,
            Severidade.CRITICA: 4,
        }
        return ordem[self]

    @property
    def nivel_sarif(self) -> str:
        if self in (Severidade.CRITICA, Severidade.ALTA):
            return "error"
        if self == Severidade.MEDIA:
            return "warning"
        return "note"


@dataclass(frozen=True)
class Achado:
    """Um risco ou violação encontrada durante a auditoria."""

    regra_id: str
    categoria: str
    severidade: Severidade
    arquivo: str
    linha: int
    titulo: str
    detalhe: str
    recomendacao: str
    trecho_mascarado: str = ""

    def para_dict(self) -> dict[str, Any]:
        dados = asdict(self)
        dados["severidade"] = self.severidade.value
        return dados


@dataclass
class RelatorioAuditoria:
    """Consolidação dos achados e metadados da execução."""

    alvo: str
    arquivos_verificados: int
    achados: list[Achado] = field(default_factory=list)
    nao_lidos: list[str] = field(default_factory=list)

    def contar_por_severidade(self) -> dict[str, int]:
        contagem = {s.value: 0 for s in Severidade}
        for achado in self.achados:
            contagem[achado.severidade.value] += 1
        return contagem

    def deve_falhar(self, corte: Severidade) -> bool:
        return any(a.severidade.peso >= corte.peso for a in self.achados)

    def para_dict(self) -> dict[str, Any]:
        return {
            "alvo": self.alvo,
            "arquivos_verificados": self.arquivos_verificados,
            "nao_lidos": self.nao_lidos,
            "total_achados": len(self.achados),
            "por_severidade": self.contar_por_severidade(),
            "achados": [a.para_dict() for a in self.achados],
        }
