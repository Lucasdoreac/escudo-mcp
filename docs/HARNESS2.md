# Auditoria de propostas no Harness²

Em 11/12/2026, a integração foi exercitada no Mac com Python 3.12, no código do Google de revisão `6868817518876de8fd170c6a8354daca273b6191`. O artigo distingue a melhoria para a tarefa atual e o aprendizado reutilizado em tarefas futuras. Cada um precisa de uma decisão própria de segurança. [Artigo](https://arxiv.org/abs/2610.14224) · [Demonstração oficial](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/README.md#L90-L99)

## Onde o Escudo entra

- **Antes de testar a proposta.** O editor devolve uma árvore de textos. O Harness² ajusta as referências a habilidades, valida a estrutura e chama `adapter.validate_tree(new)`. O adaptador do Escudo verifica os textos e conserva a validação do adaptador original. Um `ValueError` permite nova tentativa. Esgotadas as tentativas, o Harness² usa a árvore anterior. Uma regra escrita dentro da própria proposta poderia ser editada pelo agente. [Aceitação](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/core/recursion.py#L114-L138) · [Nova tentativa e retorno à árvore anterior](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/core/recursion.py#L236-L259)
- **Antes de guardar a melhoria.** A biblioteca grava a árvore adotada, a justificativa e a experiência, depois reconstrói o índice. A subclasse do Escudo examina esses dados antes da primeira alteração em disco. A restauração de tarefas concluídas também chama o método `add`. [Gravação](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/core/library.py#L106-L152) · [Restauração](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/core/schedule.py#L201-L236)

O auditor existente lia arquivos em disco e procurava instruções suspeitas dentro de manifestos. Agora recebe a árvore em memória, reaproveita as regras de segredo e MCP e também procura instruções nos textos livres, comandos de interpretador e formas literais de autoaprovação. A exceção da política contém apenas os códigos das regras. O protocolo MCP recomenda que uma pessoa possa negar chamadas. Os nomes dos campos de autoaprovação dependem do cliente. [Especificação MCP](https://modelcontextprotocol.io/specification/2025-11-25/server/tools#user-interaction-model)

## Uso

Com o Harness² instalado ou no caminho de módulos do Python, passe as duas peças a `run_task`. No exemplo, `adaptador` e `editor` são os objetos de quem chama, e `pasta` é um diretório de execução novo. O exemplo completo com o editor local está em [provas/ciclo.py](../provas/ciclo.py).

```python
from escudo_mcp.harness2 import AdaptadorAuditado, BibliotecaAuditada
from harness2.core.schedule import run_task

biblioteca = BibliotecaAuditada(pasta / "agg", adaptador.domain_of(tarefa),
                               adaptador.substrate.surface())
resultado = run_task(tarefa, 2, modes=("agg",), adapter=AdaptadorAuditado(adaptador),
                     prop=editor, runs_root=pasta / "runs", library=biblioteca)
```

Para vários modos, passe `libraries` com uma biblioteca auditada por modo e domínio. A entrada `run_domain` cria internamente a biblioteca comum. A ligação acima usa o parâmetro público de `run_task`. [Código do agendador](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/core/schedule.py#L619-L635) · [Criação das bibliotecas](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/core/schedule.py#L737-L757)

## Reprodução e alcance

Execute `./provas/rodar.sh` com `uv`, o pacote de testes já em cache, Python 3.12 e o clone local na revisão acima. A rotina usa por padrão `/private/tmp/harness2-escudo-mcp`. Para uso diário, configure `HARNESS2_SRC` com um clone durável e `HARNESS2_PYTHON` com o caminho do interpretador se necessário. A falta de um pré-requisito encerra a rotina com erro.

A prova compara o conteúdo recebido pelo executor com a marca plantada, observa o código de recusa na nova tentativa do editor, verifica a entrada limpa em disco e compara o índice antes e depois da lição recusada. Duas tarefas, modo paralelo, `k=2`, 12 recusas, 16 execuções locais, uma lição gravada e uma recusada.

As regras reconhecem padrões literais. Código indireto ou ofuscado e instruções reformuladas podem passar. Comandos legítimos podem ser recusados. A política recusa integralmente o arquivo de comandos automáticos do Codex quando preenchido. Um manifesto MCP solto fora dos caminhos editáveis já é rejeitado pelo próprio Harness². A integração cobre a árvore aceita pelo método, sem isolamento de processos, auditoria do editor enquanto ele escreve, limpeza das tentativas em disco ou revisão retroativa de bases e bibliotecas preexistentes. A demonstração usou a superfície OpenCode e o executor local determinístico. Execução com modelos, Codex real, modo sequencial e restauração ficaram sem medição nesta prova. [Caminhos editáveis](https://github.com/google-research/harness2/blob/6868817518876de8fd170c6a8354daca273b6191/harness2/core/tree.py#L92-L110)
