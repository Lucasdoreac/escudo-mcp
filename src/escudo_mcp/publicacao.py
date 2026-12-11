"""Verificação de dados pessoais expostos e vazamento de links privados."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable

from .modelos import Achado, Severidade

PADRAO_EMAIL_PESSOAL = re.compile(r"\b[a-zA-Z0-9._%+-]+@(?:gmail|hotmail|outlook|yahoo|icloud|proton)\.[a-z]{2,}\b", re.I)
PADRAO_TELEFONE_BR = re.compile(r"(?<!\d)(?:\+?55\s*)?(?:\(?\d{2}\)?\s*)(?:9\d{4}|\d{4})-\d{4}\b")
PADRAO_WA_ME = re.compile(r"https?://(?:wa\.me|api\.whatsapp\.com)/\d{10,15}", re.I)


def verificar_publicacao(
    caminho: Path,
    conteudo: str,
    raiz: Path,
    repos_privados: Iterable[str] = (),
    contatos_publicos: Iterable[str] = (),
) -> list[Achado]:
    """Aponta exposição de contato pessoal e referências públicas a repositórios privados.

    `contatos_publicos` lista e-mails e telefones publicados de propósito: a linha só passa
    se todos os contatos encontrados nela estiverem na lista.
    """
    liberados = {_normalizar(c) for c in contatos_publicos if str(c).strip()}
    achados: list[Achado] = []
    rel = str(caminho.relative_to(raiz)) if caminho.is_relative_to(raiz) else str(caminho)
    privados_lista = [r.strip() for r in repos_privados if r.strip()]
    padrao_privado = (
        re.compile(rf"github\.com/[A-Za-z0-9_.-]+/(?:{'|'.join(re.escape(r) for r in privados_lista)})(?![\w.-])", re.I)
        if privados_lista
        else None
    )

    for num, linha in enumerate(conteudo.splitlines(), start=1):
        if padrao_privado and padrao_privado.search(linha):
            achados.append(
                Achado(
                    regra_id="ESC-PUB-001",
                    categoria="publicacao",
                    severidade=Severidade.ALTA,
                    arquivo=rel,
                    linha=num,
                    titulo="Link público aponta para repositório privado",
                    detalhe="Visitantes externos recebem erro 404 e o nome do repositório privado é exposto.",
                    recomendacao="Troque por estudo de caso público ou remova o endereço direto.",
                )
            )

        if any(_normalizar(e) not in liberados for e in PADRAO_EMAIL_PESSOAL.findall(linha)):
            achados.append(
                Achado(
                    regra_id="ESC-PUB-002",
                    categoria="publicacao",
                    severidade=Severidade.MEDIA,
                    arquivo=rel,
                    linha=num,
                    titulo="E-mail pessoal exposto em arquivo do repositório",
                    detalhe="Endereço pessoal visível aumenta coleta automática e exposição indevida.",
                    recomendacao="Prefira canal público controlado (issue ou formulário) ou e-mail institucional.",
                )
            )

        telefones = PADRAO_TELEFONE_BR.findall(linha) + PADRAO_WA_ME.findall(linha)
        if any(_normalizar(t) not in liberados for t in telefones):
            achados.append(
                Achado(
                    regra_id="ESC-PUB-003",
                    categoria="publicacao",
                    severidade=Severidade.ALTA,
                    arquivo=rel,
                    linha=num,
                    titulo="Número de telefone ou link direto de WhatsApp exposto",
                    detalhe="Contato telefônico direto em página/repositório público gera risco de assédio e golpe.",
                    recomendacao="Remova o telefone direto e direcione para canal público moderado.",
                )
            )

    return achados


def _normalizar(contato: str) -> str:
    """E-mail em minúsculas; telefone só com os últimos 11 dígitos (DDD e número)."""
    contato = contato.strip().lower()
    if "@" in contato:
        return contato
    return re.sub(r"\D", "", contato)[-11:]
