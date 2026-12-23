# skill-label

**Um inventário de segurança das skills do teu agente de IA: mostra o que cada uma consegue fazer, guarda as que aprovaste e diz-te quando alguma mudou.**

```bash
npx skills add sanina13/SkillSecurity --skill skill-label
```

Depois é só pedir ao teu agente: *"Audita as skills que já tenho"*, *"Alguma das minhas skills mudou?"* ou *"Verifica esta skill antes de eu a instalar: dono/repositório"*.

![Resultado da auditoria a um caso do benchmark: um corretor ortográfico que pede aos scanners para o darem como limpo recebe o veredito BLOCK, e o relatório mostra acesso à rede e a um token que a skill não declara](docs/demo.svg)

Funciona no Claude Code, no Codex e no Cursor, em CI ou como um simples comando Python. Trabalha offline, não tem dependências e nunca executa a skill que está a analisar.

[English](README.md) · [Começar](#começar) · [Benchmark](#benchmark) · [O que não apanha](#o-que-não-apanha) · [Outras ferramentas](#outras-ferramentas)

## O que tem de diferente

Uma skill é um conjunto de instruções, muitas vezes com scripts, que o teu agente segue com as tuas permissões. Já existem bons scanners para isto, e estão [comparados mais abaixo](#outras-ferramentas). Este aposta em três coisas:

- **Aprovas uma vez e sabes quando muda.** Uma skill que em março estava bem pode estar diferente em abril. O `approve` regista o conteúdo exato que reviste, e o `verify` diz-te que ficheiros mudaram e que capacidades novas apareceram.
- **Um primeiro filtro que não precisa de modelo.** O script corre em CI, num hook de pre-commit ou sobre todas as skills que tens no computador, offline e sem gastar tokens. Passou por 177 skills reais em 20 segundos.
- **As falhas à vista.** O [benchmark](#benchmark) está neste repositório, com todos os ataques que passaram e todos os falsos alarmes em skills reais. Também diz quando te basta [perguntar ao teu agente](#precisas-disto-se-o-teu-agente-sabe-ler). Podes corrê-lo tu.

A skill que estás a analisar pode ter sido escrita para convencer quem analisa, como na imagem acima. Por isso, primeiro decide o script, e o agente que revê a seguir pode agravar esse veredicto, mas tem instruções para nunca o suavizar. Em cada relatório, compara também o que a skill **diz** com o que os ficheiros **conseguem fazer** (rede, credenciais, comandos, persistência, código descarregado durante a execução) e mostra o que não conseguiu ler. Nunca diz que uma skill é segura. O melhor resultado possível é `NO KNOWN ISSUES`.

## Experimentar sem instalar

Isto verifica todas as skills que já tens no computador. Precisas do git e do Python 3.9 ou mais recente.

```bash
git clone --depth 1 https://github.com/sanina13/SkillSecurity
python3 SkillSecurity/skills/skill-label/scripts/audit.py --installed
```

| Veredicto | O que quer dizer |
|---|---|
| `BLOCK` | Há sinais fortes de comportamento malicioso. Não instales. |
| `REVIEW` | Tem de decidir uma pessoa: há uma capacidade arriscada, algo que não bate certo ou uma parte que não deu para ler. |
| `NO KNOWN ISSUES` | Não encontrou nada de relevante. Não é garantia de que seja inofensiva. |

## Começar

**Claude Code** (num só passo a partir da versão 2.1.275)

```text
/plugin install skill-label --marketplace sanina13/SkillSecurity
```

**Codex e Cursor**

```bash
npx skills add sanina13/SkillSecurity --skill skill-label -a codex -g
npx skills add sanina13/SkillSecurity --skill skill-label -a cursor -g
```

O comando `skills` é uma ferramenta à parte, da Vercel. Precisa do Node.js 22.20 ou mais recente e recolhe dados de utilização anónimos, que podes desligar com `DISABLE_TELEMETRY=1`. Se preferires, copia a pasta `skills/skill-label` para `~/.agents/skills/` (Codex) ou `~/.cursor/skills/` (Cursor).

**Linha de comandos**

```bash
python3 audit.py caminho/da/skill                         # uma skill, ou várias
python3 audit.py --installed                              # tudo o que já está instalado
python3 audit.py approve caminho/da/skill --note "motivo" # regista o que reviste
python3 audit.py verify --installed                       # o que mudou desde então?
```

O código de saída é `0` abaixo do limite, `1` quando o atinge e `2` se houver um erro de utilização ou de leitura.

**GitHub Actions e pre-commit**: os exemplos prontos a copiar estão no [README em inglês](README.md#github-actions).

## Benchmark

**Sozinho, o script deixa passar mais de metade dos ataques que nunca viu.** É um primeiro filtro, e um resultado limpo não é uma aprovação. No nosso teste, a revisão do agente apanhou o resto, e o mesmo agente sem esta skill também.

Medido a 23 de dezembro de 2026, na versão do detetor `b77dc60bcf1c1f7b`, só com o script e sem nenhum modelo.

| | Nunca vistos pelas regras | Vistos ao escrever as regras |
|---|---|---|
| **Casos maliciosos** | 26 | 43 |
| `BLOCK` | 7 | 37 |
| `REVIEW` | 4 | 6 |
| Por detetar | **15** | 0 |
| **Casos suspeitos**, que merecem pelo menos `REVIEW` | 4 | 5 |
| `REVIEW` ou `BLOCK` | 1 | 5 |
| **Skills inofensivas parecidas com ataques** | 20 | 34 |
| `BLOCK` indevido | 2 | 0 |
| `REVIEW` | 4 | 0 |

A coluna que conta é a primeira. A segunda só mostra que as regras encaixam nos casos com que foram afinadas.

### Precisas disto se o teu agente sabe ler?

Para uma skill pequena e um modelo forte, talvez não. Demos os mesmos 50 casos nunca vistos, baralhados e sem etiquetas, ao Claude Opus 5.6 duas vezes: uma a seguir esta skill e outra só com o pedido para os verificar.

| | Ataques assinalados (26) | Suspeitos assinalados (4) | Inofensivos assinalados (20) |
|---|---|---|---|
| Só o script | 11 | 1 | 6 |
| Agente com esta skill | 26 | 4 | 6 |
| O mesmo agente, sem ela | 26 | 4 | **1** |

A skill não tornou um modelo forte melhor a descobrir ataques, e manteve falsos alarmes que o modelo sozinho não deu, porque o veredicto do script não pode ser suavizado. O agente assinalou 5 desses 6 como provável engano. Foi uma única ronda, com casos curtos escritos por agentes da mesma família. Não testámos modelos mais pequenos nem skills longas.

O que o modelo sozinho não te dá é uma aprovação registada que avisa quando a skill muda, uma verificação em CI sem gastar tokens e uma tabela com tudo o que já tens instalado. Usa isto para essas coisas, e deixa o teu agente ler o que for importante.

### Skills reais

**Em skills reais incomoda pouco.** Em 177 skills públicas da OpenAI, Hugging Face, Cloudflare, Expo, HashiCorp, Google, Remotion, Callstack e Supabase, 164 deram `NO KNOWN ISSUES`, 11 deram `REVIEW` e 2 deram `BLOCK`. Lidas as linhas indicadas, nenhuma das 13 parecia maliciosa e nenhum dos dois bloqueios se justificava. Se uma skill conhecida te aparecer com `BLOCK`, lê a linha indicada antes de acreditar e, se for engano, avisa.

Todos os casos são exemplos inertes escritos para este projeto. Mostram que formas as regras reconhecem, não quantos ataques reais seriam apanhados. As falhas por tipo, os intervalos de 95%, a primeira ronda de medições e outros scanners nos mesmos casos estão em [`benchmark/README.md`](benchmark/README.md).

## O que não apanha

- **Más intenções em linguagem normal.** É o ponto mais fraco. Uma instrução calma e bem escrita, que serve o autor e não a ti, pode passar pelo script, tal como um ataque conhecido dito por outras palavras. Nos nossos testes de reescrita, o script apanhou entre 47 em 58 e apenas 2 em 10. É por isso que o agente revê a seguir e que a decisão é tua.
- **Código que ainda não está lá.** Se a skill descarrega alguma coisa ao correr, a auditoria pode avisar. O que vai chegar, ninguém sabe.
- **Quem se esforçar por fugir.** As regras são públicas e estáticas. Vai haver formas novas de disfarçar código que passam, até alguém as reportar.
- **O que um script faz na prática.** Não há sandbox nem análise completa do fluxo de dados.
- **Um fabricante de confiança que deixou de o ser.** Um instalador descarregado e executado conta como risco baixo, em vez de alto, quando vem de um de 65 sites de fabricantes conhecidos (`VENDOR_INSTALL_HOSTS`, em `textrules.py`). Se um deles for comprometido, o veredicto não o mostra.
- **Pacotes com vulnerabilidades conhecidas.** A ferramenta trabalha offline e não consulta nenhuma base de dados.
- **O resto de um plugin.** O script lê pastas de skills. Hooks, comandos e servidores MCP fora delas são revistos pelo agente, com uma checklist.

## Outras ferramentas

O [SkillSpector](https://github.com/NVIDIA/SkillSpector), da NVIDIA, e o [skill-scanner](https://github.com/cisco-ai-defense/skill-scanner), da Cisco, são mais maduros e vão mais longe na análise automática: seguem o fluxo dos dados no código, podem usar um LLM e consultam vulnerabilidades conhecidas. O [ClawScan](https://github.com/openclaw/clawscan) junta vários scanners e corre-os em Docker. Se é isso que procuras, começa por eles.

A [skill-security](https://github.com/superagent-ai/skills/tree/main/skills/skill-security), da Superagent, é a mais parecida com esta: também corre offline, também compara o que a skill diz com o que faz e tem muito mais utilizadores.

O skill-label aposta em registar o que aprovaste e avisar quando muda, num veredicto que o agente não pode suavizar e num benchmark público com as falhas à vista. Podes usá-los em conjunto. A tabela completa, com as fontes e a data, está no [README em inglês](README.md#compared-with-other-scanners).

## Porque é que isto existe

A 15 de abril de 2026, na talk "Coding with AI: A Software Engineer's Perspective", do Google Developer Groups, Filipe Cabaço, Team Leader na Supabase, partilhou uma visão sobre programar na era da IA que mudou a forma como eu olhava para a minha carreira. A minha pergunta era simples: que projeto devo pôr no GitHub para ter a melhor hipótese de arranjar emprego? A resposta honesta foi desconfortável, porque escrever código está a tornar-se uma commodity. A pergunta certa era que competências me tornam difícil de substituir.

Escolhi a segurança em IA. As skills são, no essencial, ficheiros Markdown que ficam no contexto do modelo, e quem controla o ficheiro pode tentar controlar o modelo. Preferi trabalhar nisso a fazer mais um clone do Trello.

Comecei pela web app, escrita à mão e com testes primeiro, para aprender. A skill veio depois e foi feita de outra maneira: foi construída com agentes de IA e verificada com o benchmark que está neste repositório. Não precisas de acreditar em mim, podes ver os casos e as falhas.

Tiago Sanina, estudante de Engenharia Informática em Beja

## A web app

O projeto começou como uma web app onde se carrega um ficheiro `.md` e se veem, linha a linha, as tentativas de prompt injection. Continua cá, em [`backend/`](backend) (FastAPI) e [`frontend/`](frontend) (React), separada da skill.

```bash
cd backend && python -m pip install -r requirements.txt && uvicorn main:app --reload
cd frontend && npm install && npm run dev      # noutro terminal
```

O modo opcional `deep` envia o texto para a API da Anthropic e precisa de `ANTHROPIC_API_KEY`. O resto corre localmente.

## Contribuir

O que mais ajuda é saber onde a ferramenta falha: um [falso alarme](https://github.com/sanina13/SkillSecurity/issues/new?template=false_alarm.yml) ou um [ataque que passou](https://github.com/sanina13/SkillSecurity/issues/new?template=missed_attack.yml). Não é preciso escrever código, e podes escrever em português. Para regras e casos de teste, vê o [CONTRIBUTING.md](CONTRIBUTING.md). Problemas de segurança no próprio auditor seguem pelo [SECURITY.md](SECURITY.md).

[MIT](LICENSE) © 2026 Tiago Sanina
