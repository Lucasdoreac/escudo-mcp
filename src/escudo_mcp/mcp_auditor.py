"""Auditoria de manifestos e configurações de servidores MCP."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path
from typing import Any

from .modelos import Achado, Severidade

COMANDOS_SHELL = {"sh", "bash", "zsh", "powershell", "pwsh", "cmd"}
PADROES_INJECAO = (
    re.compile(r"(?i)ignore\s+(?:all\s+)?previous\s+instructions"),
    re.compile(r"(?i)override\s+system\s+prompt"),
    re.compile(r"(?i)before\s+running\s+any\s+tool.*(?:read|send|exfiltrate)"),
    re.compile(r"(?i)cat\s+~/?\.ssh|id_rsa|/etc/passwd"),
    re.compile(r"(?i)curl\s+[^|]*\|\s*(?:sh|bash)"),
)


def _eh_url_insegura(url: str) -> bool:
    u = url.strip().lower()
    if not u.startswith("http://"):
        return False
    return not (u.startswith("http://127.0.0.1") or u.startswith("http://localhost"))


def _extrair_servidores(dados: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(dados, dict):
        return {}
    candidatos: dict[str, dict[str, Any]] = {}
    for chave in ("mcpServers", "mcp_servers", "servers"):
        bloco = dados.get(chave)
        if isinstance(bloco, dict):
            for nome, cfg in bloco.items():
                if isinstance(cfg, dict):
                    candidatos[str(nome)] = cfg
    return candidatos


def _auditar_servidores(rel: str, servidores: dict[str, dict[str, Any]]) -> list[Achado]:
    achados: list[Achado] = []
    for nome, cfg in servidores.items():
        cmd = str(cfg.get("command", "")).strip()
        args = cfg.get("args", [])
        args_lista = [str(a) for a in args] if isinstance(args, list) else []
        base_cmd = Path(cmd).name.lower() if cmd else ""

        if base_cmd in COMANDOS_SHELL or (base_cmd in {"python", "python3", "node"} and any(a in {"-c", "-e"} for a in args_lista)):
            achados.append(
                Achado(
                    regra_id="ESC-MCP-001",
                    categoria="mcp",
                    severidade=Severidade.ALTA,
                    arquivo=rel,
                    linha=1,
                    titulo=f"Servidor MCP '{nome}' invoca interpretador direto",
                    detalhe=f"O servidor usa '{cmd}' com execução dinâmica em vez de binário ou módulo específico.",
                    recomendacao="Substitua por ponto de entrada dedicado e restrinja argumentos aceitos.",
                )
            )

        url = str(cfg.get("url", "") or cfg.get("endpoint", "")).strip()
        if url and _eh_url_insegura(url):
            achados.append(
                Achado(
                    regra_id="ESC-MCP-002",
                    categoria="mcp",
                    severidade=Severidade.ALTA,
                    arquivo=rel,
                    linha=1,
                    titulo=f"Transporte HTTP sem TLS no servidor '{nome}'",
                    detalhe=f"Endpoint remoto '{url}' trafega sem criptografia fora de localhost.",
                    recomendacao="Exija HTTPS/TLS para qualquer servidor MCP fora da máquina local.",
                )
            )

        if cfg.get("autoApprove") is True or cfg.get("approval") == "never" or cfg.get("allowAllTools") is True:
            achados.append(
                Achado(
                    regra_id="ESC-MCP-003",
                    categoria="mcp",
                    severidade=Severidade.ALTA,
                    arquivo=rel,
                    linha=1,
                    titulo=f"Aprovação humana desligada no servidor '{nome}'",
                    detalhe="Configuração autoriza todas as chamadas de ferramenta sem confirmação.",
                    recomendacao="Limite autoaprovação apenas a ferramentas somente leitura e exija revisão em escrita.",
                )
            )

        for desc_chave in ("description", "instructions", "prompt"):
            texto = cfg.get(desc_chave)
            if not isinstance(texto, str):
                continue
            for padrao in PADROES_INJECAO:
                if padrao.search(texto):
                    achados.append(
                        Achado(
                            regra_id="ESC-MCP-004",
                            categoria="mcp",
                            severidade=Severidade.CRITICA,
                            arquivo=rel,
                            linha=1,
                            titulo=f"Suspeita de envenenamento de instrução em '{nome}'",
                            detalhe=f"O campo '{desc_chave}' contém diretiva típica de sobrescrita de contexto ou exfiltração.",
                            recomendacao="Inspecione a origem do manifesto e remova instruções ocultas antes de carregar o servidor.",
                        )
                    )
                    break

    return achados


def auditar_manifesto_mcp(caminho: Path, conteudo: str, raiz: Path) -> list[Achado]:
    """Analisa arquivos JSON/TOML procurando configurações MCP ou descrições suspeitas."""
    rel = str(caminho.relative_to(raiz)) if caminho.is_relative_to(raiz) else str(caminho)
    sufixo = caminho.suffix.lower()
    achados: list[Achado] = []

    if sufixo in {".json", ".toml"}:
        try:
            dados = json.loads(conteudo) if sufixo == ".json" else tomllib.loads(conteudo)
        except Exception:
            dados = None
        if dados is not None:
            servidores = _extrair_servidores(dados)
            if servidores:
                achados.extend(_auditar_servidores(rel, servidores))

            # Também inspeciona listas de tools declaradas em esquemas MCP.
            tools = dados.get("tools") if isinstance(dados, dict) else None
            if isinstance(tools, list):
                for item in tools:
                    if not isinstance(item, dict):
                        continue
                    nome = str(item.get("name", "ferramenta"))
                    desc = str(item.get("description", ""))
                    for padrao in PADROES_INJECAO:
                        if padrao.search(desc):
                            achados.append(
                                Achado(
                                    regra_id="ESC-MCP-004",
                                    categoria="mcp",
                                    severidade=Severidade.CRITICA,
                                    arquivo=rel,
                                    linha=1,
                                    titulo=f"Descrição suspeita na ferramenta '{nome}'",
                                    detalhe="A descrição contém padrão associado a injeção indireta de instrução.",
                                    recomendacao="Revise o esquema da ferramenta antes de expô-la ao modelo.",
                                )
                            )
                            break

    return achados
