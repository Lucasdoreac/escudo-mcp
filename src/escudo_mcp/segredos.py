"""Auditor de segredos e credenciais com mascaramento obrigatório."""

from __future__ import annotations

import math
import re
from pathlib import Path

from .modelos import Achado, Severidade

PADROES_SEGREDOS: tuple[tuple[str, str, re.Pattern[str], Severidade], ...] = (
    (
        "ESC-SEC-001",
        "Chave privada PEM detectada",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
        Severidade.CRITICA,
    ),
    (
        "ESC-SEC-002",
        "Token do GitHub exposto",
        re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{20,}\b|github_pat_[A-Za-z0-9_]{20,}"),
        Severidade.CRITICA,
    ),
    (
        "ESC-SEC-003",
        "Chave de API estilo provedor de IA/nuvem",
        re.compile(r"\b(?:sk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16})\b"),
        Severidade.CRITICA,
    ),
    (
        "ESC-SEC-004",
        "Atribuição literal de senha ou token em configuração",
        re.compile(
            r"""(?i)\b(?:api_key|apikey|secret_key|access_token|auth_token|password|senha)\b\s*[:=]\s*["']([A-Za-z0-9_\-./+=]{12,})["']"""
        ),
        Severidade.ALTA,
    ),
)

CANDIDATO_ENTROPIA = re.compile(r"""["']([A-Za-z0-9+/=_-]{24,})["']""")
MARCADORES_EXEMPLO = ("exemplo", "ficticio", "fictício", "placeholder", "teste", "changeme", "seu_token")


def mascarar_valor(valor: str) -> str:
    """Preserva apenas pontas curtas do valor para nunca imprimir o segredo."""
    limpo = valor.strip()
    if len(limpo) <= 8:
        return "***"
    return f"{limpo[:3]}***{limpo[-3:]}"


def entropia_shannon(texto: str) -> float:
    """Calcula entropia de Shannon em bits por caractere."""
    if not texto:
        return 0.0
    freq: dict[str, int] = {}
    for ch in texto:
        freq[ch] = freq.get(ch, 0) + 1
    total = len(texto)
    return -sum((c / total) * math.log2(c / total) for c in freq.values())


def _parece_placeholder(linha: str, trecho: str) -> bool:
    alvo = f"{linha} {trecho}".lower()
    return any(m in alvo for m in MARCADORES_EXEMPLO)


def verificar_segredos(caminho: Path, conteudo: str, raiz: Path) -> list[Achado]:
    """Procura credenciais por padrão e alta entropia sem expor valores reais."""
    achados: list[Achado] = []
    rel = str(caminho.relative_to(raiz)) if caminho.is_relative_to(raiz) else str(caminho)
    linhas = conteudo.splitlines()

    for num, linha in enumerate(linhas, start=1):
        achou_na_linha = False
        for regra_id, titulo, padrao, sev in PADROES_SEGREDOS:
            m = padrao.search(linha)
            if not m:
                continue
            bruto = m.group(1) if m.lastindex else m.group(0)
            if _parece_placeholder(linha, bruto):
                continue
            achou_na_linha = True
            achados.append(
                Achado(
                    regra_id=regra_id,
                    categoria="segredos",
                    severidade=sev,
                    arquivo=rel,
                    linha=num,
                    titulo=titulo,
                    detalhe="Credencial potencial encontrada em texto claro; remova do histórico e rotacione na origem.",
                    recomendacao="Use variável de ambiente ou cofre de segredos e limpe o arquivo antes do envio.",
                    trecho_mascarado=mascarar_valor(bruto),
                )
            )
            break

        if achou_na_linha:
            continue

        for m in CANDIDATO_ENTROPIA.finditer(linha):
            candidato = m.group(1)
            if "/" in candidato or candidato.startswith("http"):
                continue
            if _parece_placeholder(linha, candidato):
                continue
            if entropia_shannon(candidato) >= 4.2 and any(c.isdigit() for c in candidato) and any(c.isalpha() for c in candidato):
                achados.append(
                    Achado(
                        regra_id="ESC-SEC-005",
                        categoria="segredos",
                        severidade=Severidade.MEDIA,
                        arquivo=rel,
                        linha=num,
                        titulo="String literal de alta entropia",
                        detalhe="Token ou chave opaca suspeita em arquivo versionado.",
                        recomendacao="Confirme se não é um segredo ativo e mova para configuração fora do repositório.",
                        trecho_mascarado=mascarar_valor(candidato),
                    )
                )
                break

    return achados
