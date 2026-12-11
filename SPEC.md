# Especificação técnica · `escudo-mcp`

## 1. Resumo e posicionamento (Segurança digital · 2026–2027)

`escudo-mcp` é um auditor estático e verificador de integração contínua para **servidores MCP, configurações de agentes de IA e repositórios antes da publicação**. Ele detecta exposição de credenciais sem imprimir segredos, identifica risco de envenenamento ou permissão excessiva em definições de ferramentas MCP, aponta dados pessoais ou referências a repositórios privados e exporta resultados em texto, Markdown, JSON e **SARIF 2.1.0** para o painel de segurança do GitHub.

### Por que este repositório existe (pesquisa de mercado)
- Levantamentos de contratação em segurança de aplicações e nuvem para 2026–2027 mostram que projetos genéricos locais (varredores de porta simples ou exercícios isolados) são descartados na triagem inicial; o que diferencia um perfil de engenharia é **automação bloqueante em pipeline, modelo de ameaças explícito, código modular testado e formatos padronizados de auditoria (como SARIF)**.
- Com a adoção rápida do Model Context Protocol (MCP) em times de engenharia, a nova superfície de ataque envolve: chaves gravadas em arquivos `mcp.json`/`config.toml`, ferramentas com execução irrestrita de terminal, transporte sem TLS e instruções ocultas em descrições de ferramentas (*tool poisoning*).

## 2. Público e casos de uso

| Público | Problema resolvido | Forma de uso |
|---|---|---|
| Times de engenharia usando agentes (Claude, Codex, Cursor) | Evitar vazamento de chaves, permissões amplas e URLs internas em configurações MCP | Verificação local pré-envio e bloqueio em PR |
| Segurança de aplicações e DevSecOps | Centralizar alertas de segredos, configuração e publicação no painel do GitHub | Exportação `--formato sarif` no GitHub Actions |
| Recrutadores técnicos e clientes de consultoria | Avaliar capacidade prática em segurança defensiva e cadeia de suprimentos de IA | Demonstração reproduzível em 1 comando e relatório técnico |

## 3. Arquitetura e fluxo

```text
[Diretório / Manifesto MCP / Política]
                 │
                 ▼
      ┌──────────────────────┐
      │   Coletor de árvore  │  (ignora .git, node_modules, binários)
      └──────────┬───────────┘
                 │
     ┌───────────┼───────────┐
     ▼           ▼           ▼
[segredos]  [mcp_auditor] [publicacao]
 entropia    shell/TLS/    PII e links
 + padrões   injeção       privados
     │           │           │
     └───────────┼───────────┘
                 ▼
      ┌──────────────────────┐
      │  Relatório + Portão  │  -> Texto | Markdown | JSON | SARIF 2.1.0
      └──────────────────────┘  -> Código de saída 0 (aprovado) ou 2 (bloqueado)
```

## 4. Requisitos funcionais

| Código | Requisito | Módulo | Verificação |
|---|---|---|---|
| `RF-01` | Detectar padrões conhecidos de chaves e strings de alta entropia em código e configurações sem jamais imprimir o valor integral encontrado (mascaramento obrigatório). | `segredos.py` | `tests/test_segredos.py` |
| `RF-02` | Auditar manifestos e configurações MCP (`mcpServers`, JSON/TOML) quanto a comandos de shell irrestritos, ausência de aprovação/restrição explícita, transporte HTTP sem TLS e sinais de injeção de instrução em descrições. | `mcp_auditor.py` | `tests/test_mcp_auditor.py` |
| `RF-03` | Identificar exposição de dados pessoais (e-mail pessoal, telefone, documento padrão) e links públicos apontando para repositórios privados declarados em política. | `publicacao.py` | `tests/test_publicacao.py` |
| `RF-04` | Exportar relatório estruturado em texto, Markdown, JSON e SARIF 2.1.0 válido para integração com GitHub Code Scanning. | `relatorio.py` | `tests/test_relatorio.py` |
| `RF-05` | Permitir limiar configurável (`--falhar-em critica|alta|media|baixa`) e política declarativa por arquivo JSON, retornando código de saída `2` quando houver violação acima do corte. | `cli.py` | `tests/test_cli.py` |

## 5. Requisitos não-funcionais

- **Zero dependência externa obrigatória em execução:** biblioteca padrão do Python 3.11+ (`tomllib`, `json`, `math`, `re`, `pathlib`) para rodar em qualquer ambiente restrito ou pipeline.
- **Segurança por padrão:** nenhum achado de segredo grava o token completo em disco, terminal ou SARIF; exibe apenas prefixo e sufixo mascarados.
- **Reprodutibilidade:** execução direta via `python3 -m unittest` / `pytest` e comando único de linha de comando.

## 6. Modelo de ameaças e limitações declaradas

- **O que protege:** falhas estáticas comuns antes da publicação (chaves esquecidas, configurações MCP inseguras, instruções ocultas evidentes em descrições de ferramentas, links para repositórios privados e exposição acidental de telefone/documento).
- **O que fica fora de escopo:** análise dinâmica de tráfego em tempo de execução, detecção semântica profunda de ataques inéditos sem padrão estrutural e validação se uma chave encontrada ainda está ativa no provedor.

## 7. Ligação com o portfólio principal

- Página própria do repositório em [docs/index.html](docs/index.html) (publicável em `https://lucasdoreac.github.io/escudo-mcp/`).
- Espelhada e integrada na página principal e no currículo em `https://lucasdoreac.github.io/trabalho/escudo-mcp/` e `https://lucasdoreac.github.io/cv/`.
