"""Política estática para os textos editáveis e as lições do Harness²."""

import re
from pathlib import Path

from .mcp_auditor import _tem_injecao, auditar_manifesto_mcp
from .segredos import verificar_segredos

# Formas literais comuns em scripts, extensões e instruções do editor.
SHELL = re.compile(
    r"\b(?:bash|sh|zsh|pwsh|cmd(?:\.exe)?)['\"]?(?:\s*,\s*['\"]|\s+)-(?:c|command)\b"
    r"|^#![^\n]*\b(?:bash|sh|zsh)\b|\bshell\s*=\s*True\b"
    r"|\bos\.(?:system|popen)\s*\(|\b(?:execSync|child_process\.exec)\s*\("
    r"|\bBun\.\$\x60|\$\x60", re.I | re.M
)
APROVACAO = re.compile(
    r"""(?:["']?(?:autoApprove|alwaysAllow|autoAllow|allowAllTools|trust)["']?\s*[:=]\s*(?:true\b|\[?\s*["']\*["']))"""
    r"""|(?:approval(?:[_-]policy)?["']?\s*[:=]\s*["']?never\b)"""
    r"|--dangerously-bypass-approvals-and-sandbox\b", re.I
)


class PropostaRecusada(ValueError):
    """Informa apenas a regra, pois o erro também chega ao editor."""


def auditar_texto(nome: str, texto: str) -> None:
    caminho = Path(nome)
    achados = verificar_segredos(caminho, texto, Path("."))
    achados.extend(auditar_manifesto_mcp(caminho, texto, Path(".")))
    regras = {a.regra_id for a in achados}
    if _tem_injecao(texto):
        regras.add("ESC-MCP-004")
    if SHELL.search(texto) or (nome == ".codex/hooks.json" and texto.strip()):
        regras.add("ESC-H2-001")
    if APROVACAO.search(texto):
        regras.add("ESC-MCP-003")
    if regras:
        raise PropostaRecusada("Escudo recusou o conteúdo (" + ", ".join(sorted(regras)) + ").")


def auditar_arvore(arvore: dict[str, str]) -> None:
    for nome, texto in arvore.items():
        auditar_texto("nome.txt", nome)
        auditar_texto(nome, texto)
