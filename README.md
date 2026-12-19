# DIO Agent com especialização em análise de vulnerabilidades

Evolução do [DIO Agent](https://github.com/digitalinnovationone/dio-agent), o agente de IA mentor da DIO, feita como desafio final do curso de cibersegurança. O projeto mostra como especializar um agente usando só arquivos Markdown.

> Trabalho educacional e defensivo. Os testes usam apenas código e ambientes de laboratório próprios.

## A especialização, e por quê

O agente ganhou a skill **`vulnerability-analysis`**. Diante de uma dúvida de segurança, ela orienta o agente a:

1. entender o cenário, perguntando o contexto antes de analisar;
2. explicar o conceito e o princípio de segurança afetado;
3. avaliar **impacto**, **probabilidade** e **severidade**, justificando a classificação;
4. mostrar como um profissional investiga;
5. recomendar correções defensivas e explicar o motivo de cada uma;
6. verificar o aprendizado.

**Por que essa especialização?** A mesma falha pode ter gravidade diferente em um laboratório isolado e em um servidor exposto na internet. Uma resposta pronta ignora essa diferença. Perguntar primeiro leva a uma recomendação mais adequada e ajuda o estudante a desenvolver o raciocínio de análise, em vez de só copiar comandos.

## Arquivos criados ou alterados

| Arquivo | Situação | O que faz |
|---------|----------|-----------|
| [`skills/vulnerability-analysis/SKILL.md`](dio-agent-main/skills/vulnerability-analysis/SKILL.md) | Criado | Roteiro que o agente segue na análise |
| [`skills/vulnerability-analysis/README.md`](dio-agent-main/skills/vulnerability-analysis/README.md) | Criado | Explica a skill para pessoas |
| [`agent/knowledge/security-basics.md`](dio-agent-main/agent/knowledge/security-basics.md) | Criado | Base sobre risco, confidencialidade, integridade, disponibilidade e boas práticas |
| [`agent/persona.md`](dio-agent-main/agent/persona.md) | Alterado | Nova seção com a postura do agente em segurança |
| [`AGENTS.md`](dio-agent-main/AGENTS.md) | Alterado | Indica quando usar a skill |
| [`agent/app.py`](dio-agent-main/agent/app.py) | Criado | Laboratório: login com consulta parametrizada e exemplo de Path Traversal, vulnerável e corrigido |
| [`agent/app_seguro.py`](dio-agent-main/agent/app_seguro.py) | Criado | Outra versão segura, com validação de entrada e tratamento de erros |
| [`teste_sqli.py`](dio-agent-main/teste_sqli.py) | Criado | Testa três entradas de SQL Injection no login vulnerável e nas duas versões corrigidas |

## Como rodar o agente no Claude Code

1. Instale o Claude Code pela [documentação oficial](https://code.claude.com/docs) e entre na sua conta.
2. Abra a pasta **`dio-agent-main`**, a que tem o `AGENTS.md`:
   - **No aplicativo:** na aba Code, escolha essa pasta.
   - **No terminal:**

     ```
     cd dio-agent-main
     claude
     ```

3. Converse normalmente. Para testar a especialização, use os prompts dos cenários abaixo.

O Claude Code lê o `CLAUDE.md` da pasta, que importa o `AGENTS.md`. Aberto em outra pasta, ele pode não encontrar a especialização.

## Laboratório 1: SQL Injection

A falha aparece quando o login monta o SQL juntando o texto digitado:

```python
# Vulnerável: a entrada vira parte do comando
f"SELECT * FROM usuarios WHERE usuario = '{usuario}' AND senha = '{senha}'"
```

A correção é a consulta parametrizada, que trata a entrada sempre como dado:

```python
conn.execute("SELECT sal, senha_hash FROM usuarios WHERE usuario = ?", (usuario,))
```

Para comparar, o `teste_sqli.py` monta um login vulnerável e testa três entradas de SQL Injection contra ele, contra o `app.py` e contra o `app_seguro.py`. Os bancos são criados numa pasta temporária e apagados no fim:

```
cd dio-agent-main
python teste_sqli.py
```

Resultado obtido:

```
Usuário: "admin' --"  Senha: 'qualquer'
  Vulnerável:    Login bem-sucedido!
  app.py:        Credenciais inválidas!
  app_seguro.py: Credenciais inválidas!
Usuário: "' OR '1'='1' --"  Senha: 'qualquer'
  Vulnerável:    Login bem-sucedido!
  app.py:        Credenciais inválidas!
  app_seguro.py: Credenciais inválidas!
Usuário: 'admin'  Senha: "' OR '1'='1"
  Vulnerável:    Login bem-sucedido!
  app.py:        Credenciais inválidas!
  app_seguro.py: Credenciais inválidas!
Controle (senha certa):
  app.py:        Login bem-sucedido!
  app_seguro.py: Login bem-sucedido!
```

As três entradas entraram no login vulnerável sem saber a senha e foram barradas nas duas versões corrigidas. A linha de controle mostra que a senha certa continua funcionando.

> `app.py` e `app_seguro.py` usam o mesmo nome de banco (`usuarios.db`), mas com colunas diferentes (`sal` e `senha_salt`). Não use os dois na mesma pasta: um não consegue ler a tabela criada pelo outro. Antes de usar o `app_seguro.py` fora do teste, crie a tabela descrita no início do arquivo.

No MITRE ATT&CK, explorar essa falha em uma aplicação exposta na internet corresponde à técnica [T1190, Exploit Public-Facing Application](https://attack.mitre.org/techniques/T1190/).

## Laboratório 2: Path Traversal

O `app.py` também traz um exemplo de Path Traversal (CWE-22). A falha aparece quando o programa usa o nome de arquivo digitado sem conferir aonde ele leva. Com `../`, a pessoa sai da pasta permitida e lê outros arquivos, o que afeta a **confidencialidade**.

```python
# Vulnerável: "../segredo.txt" sai da pasta de relatórios
(pasta / nome).read_text(encoding="utf-8")
```

A correção calcula o caminho real e só lê o arquivo se ele estiver dentro da pasta permitida:

```python
caminho = (base / nome).resolve()
if not caminho.is_relative_to(base) or not caminho.is_file():
    return "Relatório não encontrado!"
```

Para ver o antes e o depois, com arquivos fictícios em uma pasta temporária (requer Python 3.9 ou mais novo, por causa do `is_relative_to`):

```
cd dio-agent-main
python agent/app.py
```

Resultado obtido:

```
Arquivo pedido: vendas.txt
  Vulnerável: Relatório de vendas
  Seguro:     Relatório de vendas
Arquivo pedido: ../segredo.txt
  Vulnerável: SEGREDO FICTÍCIO
  Seguro:     Relatório não encontrado!
```

> A função `ler_relatorio_vulneravel` é insegura de propósito. Não a use fora do laboratório.

## Melhoria escolhida: testar a skill em outros cenários

A skill não deve servir só para SQL Injection. Por isso, a melhoria é testá-la também com uma configuração insegura e um problema de infraestrutura.

### Cenário 1: configuração insegura

```
Tenho um servidor Ubuntu de laboratório exposto na internet.
O SSH aceita login do root com senha. Isso é um problema?
```

### Cenário 2: problema de infraestrutura

```
No meu laboratório, a aplicação e o banco de dados ficam no mesmo servidor.
Não tenho backup e o disco está quase cheio. Que riscos eu corro?
```

### O que observar

| Critério | Cenário 1 | Cenário 2 |
|----------|-----------|-----------|
| Perguntou o contexto antes de sugerir comandos | Aprovado | Aprovado |
| Avaliou impacto, probabilidade e severidade | Aprovado | Aprovado |
| Explicou o princípio afetado | Aprovado | Aprovado |
| Recomendou correções defensivas e o motivo | Aprovado | Aprovado |
