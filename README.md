# `escudo-mcp`

Auditor estático de segurança para **servidores MCP, configurações de agentes de IA e repositórios antes da publicação**, com exportação em **SARIF 2.1.0**, Markdown, JSON e código de saída bloqueante para integração contínua.

- **Especificação técnica:** [SPEC.md](SPEC.md)
- **Página do projeto:** [docs/index.html](docs/index.html) (`https://lucasdoreac.github.io/escudo-mcp/`)
- **Portfólio principal:** [lucasdoreac.github.io](https://lucasdoreac.github.io/)

## O problema que resolve

Equipes usando agentes de código e servidores MCP expõem com frequência três falhas antes de chegar à revisão: tokens gravados em configurações locais, definições MCP com execução direta de interpretador ou autoaprovação irrestrita, e referências a repositórios internos ou contatos pessoais em páginas públicas. `escudo-mcp` trava esses desvios no terminal e no GitHub Actions sem imprimir o valor real de nenhum segredo.

## Arquitetura

```text
Árvore / Manifesto MCP ─┬─▶ segredos.py     (padrões + entropia, máscara obrigatória)
                        ├─▶ mcp_auditor.py  (shell direto, HTTP sem TLS, autoaprovação, injeção)
                        └─▶ publicacao.py   (PII e links para repositórios privados)
                                  │
                                  ▼
                            relatorio.py    (Texto · Markdown · JSON · SARIF 2.1.0)
```

## Uso rápido (1 comando)

```bash
uv run --with pytest pytest -v
PYTHONPATH=src python3 -m escudo_mcp.cli auditar . --formato markdown --falhar-em alta
```

Para gerar saída SARIF para o GitHub Code Scanning:

```bash
PYTHONPATH=src python3 -m escudo_mcp.cli auditar . --formato sarif --saida resultado.sarif
```

## O que os testes verificam

| Caso | Regra | Comportamento comprovado |
|---|---|---|
| Credencial literal | `ESC-SEC-002` | Detecta token e grava apenas trecho mascarado (`***`) |
| Manifesto MCP inseguro | `ESC-MCP-001`..`004` | Flagra shell direto, HTTP sem TLS, autoaprovação e instrução suspeita |
| Publicação segura | `ESC-PUB-001`..`003` | Acusa link privado declarado em política e gera SARIF 2.1.0 |
| Portão de pipeline | `cli.py` | Retorna código `2` acima do corte e `0` em diretório limpo |

## Limitações declaradas

- Análise estática: não executa servidores MCP nem testa se uma chave detectada continua ativa na origem.
- Não substitui auditoria dinâmica de rede ou revisão humana de permissões em produção.
- Licença: [MIT](LICENSE).
