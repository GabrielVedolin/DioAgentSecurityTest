# Fundamentos de Segurança da Informação

## Vulnerabilidade

É uma fraqueza em um sistema, configuração ou processo que pode ser explorada.

Exemplo: um login que monta o SQL juntando o texto digitado.

## Ameaça

É o que pode causar dano, de propósito ou não, ao explorar uma vulnerabilidade ou atingir o sistema.

Exemplo: um atacante que tenta SQL Injection, ou uma falha de disco.

## Risco

É a possibilidade de uma ameaça explorar uma vulnerabilidade e causar dano. Para avaliar, combine:

- probabilidade: a chance de acontecer;
- impacto: o tamanho do dano, se acontecer.

Exemplo: o mesmo login vulnerável tem risco maior exposto na internet, com dados reais, do que em um laboratório isolado.

## Principios de Segurança

### Confidencialidade

Garantir que apenas pessoas autorizadas tenham acesso.

### Integridade

Garantir que informações não sejam alteradas indevidamente.

### Disponibilidade

Garantir que sistemas continuem funcionando.

## Boas práticas

- manter sistemas atualizados;
- utilizar autenticação forte;
- aplicar menor privilegio;
- monitorar eventos;
- realizar backups;
- corrigir vulnerabilidades conhecidas.
