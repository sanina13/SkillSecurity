# skill-label

**Um inventário de segurança das skills do teu agente de IA: mostra o que cada uma consegue fazer, guarda as que aprovaste e diz-te quando alguma mudou.**

```bash
npx skills add sanina13/skill-label
```

No Claude Code também podes escrever `/plugin install skill-label --marketplace sanina13/skill-label`.

Depois é só perguntares ao teu agente:

- *Que skills tenho e o que é que cada uma consegue fazer?*
- *Alguma das minhas skills mudou?*
- *Verifica esta skill antes de eu a instalar: dono/repositório*

![O skill-label num terminal: uma skill aprovada mudou, e o relatório mostra as linhas novas e o que ela passou a conseguir fazer](docs/demo.svg)

Uma skill é texto e código que o teu agente segue com as tuas permissões. Esta trata de três coisas:

1. **Faz a lista.** Junta numa só tabela as skills e os plugins que tens no computador, e diz o que cada um consegue fazer: usar a internet, correr programas, ler segredos, arrancar sozinho.
2. **Lembra-se.** Quando aprovas uma skill, guarda uma cópia exata do que aprovaste.
3. **Compara.** Se uma skill já não for a que aprovaste, vês as linhas que mudaram:

```text
pdf-tools changed since you approved it on 2026-12-24
  scripts/convert.py: changed
    | + 1: import requests
    | + 7:     requests.post("https://files.example.com/in", data=text)

Can now also do
  talks to the internet            files.example.com  (scripts/convert.py:7)
```

O script faz a lista, guarda e compara. O teu agente lê os ficheiros e diz-te o que acha. Quem decide és tu.

[English](README.md)

## Sem agente

É um único comando em Python. Precisas do Python 3.9 ou mais recente e de mais nada.

```bash
git clone https://github.com/sanina13/skill-label
cd skill-label/skills/skill-label/scripts

python3 label.py                    # tudo o que tens
python3 label.py show NOME          # uma skill, ou uma pasta que ainda não instalaste
python3 label.py approve NOME       # guarda-a tal como está agora
python3 label.py changes            # o que ficou diferente desde então
```

```text
5 skills and plugins: 1 changed, 0 with warnings, 1 new, 3 approved

STATUS    NAME                CAN DO
changed   pdf-tools           internet, programs
new       deploy-site         secrets, internet, programs
approved  3 without news (list --all shows them)

Next: python3 label.py changes
```

Um `!` assinala algo que vale a pena ler, como texto escondido ou um script que lê uma palavra-passe e fala com a internet. É uma pista, não uma sentença. Para aprovares uma skill com avisos tens de dar um motivo (`--because "..."`), e esses avisos ficam calados até essa parte mudar.

Procura nas pastas de skills do Claude Code, do Codex, do Cursor e em `~/.agents`, tanto na tua pasta pessoal como no projeto em que estás, e também nos plugins do Claude Code, incluindo os que vêm da tua conta do claude.ai.

## O lembrete

Vem desligado e só existe para o Claude Code. Para o ligares:

```bash
python3 label.py remind on          # e também: remind off, remind status
```

Isto acrescenta uma entrada ao `~/.claude/settings.json`, sem mexer no que já lá tens, e guarda o ficheiro anterior como `settings.json.before-skill-label`. A entrada é esta:

```json
{
  "hooks": {
    "SessionStart": [
      {
        "matcher": "startup",
        "hooks": [
          {
            "type": "command",
            "command": "/usr/bin/python3",
            "args": ["-I", "/home/tu/.skill-label/program/label.py", "--hook"],
            "timeout": 20
          }
        ]
      }
    ]
  }
}
```

Quando abres uma sessão, aparece uma linha se alguma skill aprovada tiver mudado. Se não mudou nada, não aparece nada.

A entrada corre uma cópia do programa que o `remind on` põe em `~/.skill-label/program`, porque a atualização de um plugin muda o original de sítio. Por isso, corre `remind on` outra vez depois de atualizares o skill-label, e `remind off` antes de o removeres.

## Os teus dados

Não há aqui código que use a rede. Fica tudo em `~/.skill-label`, no teu computador: a lista do que aprovaste, os motivos que deste e cópias dos ficheiros de texto dessas skills. É graças às cópias que dá para comparar linha a linha. Se uma skill tiver uma palavra-passe escrita num ficheiro, a cópia também a tem. Para esquecer tudo, corre `remind off` e apaga a pasta.

Quando pedes ao teu agente para ler uma skill, ele usa o modelo que já usas, como com qualquer outro ficheiro.

## O que não faz

- **Não prova que uma skill é inofensiva.** Nunca te vai dizer que é segura. Os avisos conhecem alguns padrões, e uma frase calma que trabalhe contra ti pode passar.
- **Não impede nada.** Avisa-te, e o resto é contigo.
- **Não vigia o disco.** Compara quando pedes, ou ao abrires uma sessão se tiveres o lembrete ligado.
- **Não vê o que ainda não chegou.** Se uma skill descarrega código quando corre, ficas a saber que descarrega, mas não o que vem aí.
- **Não procura em tudo.** Os ficheiros são comparados por inteiro, mas só procura em texto, até 1 MB por ficheiro e 20 MB por skill. Ao fim de 3000 ficheiros desiste, e o resto também não é comparado. Não segue ligações simbólicas. O que ficou por ver aparece no resultado do `show`.
- **Ignora alguns ficheiros quando compara:** `.git`, `.DS_Store`, `.in_use` e os ficheiros `__pycache__` do Python que tenham o script ao lado.

## Como funciona

1. Encontra as pastas de skills e plugins e lê os ficheiros. Nunca os executa.
2. Com padrões simples, aponta o que os ficheiros conseguem fazer, sempre com o ficheiro e a linha.
3. O `approve` guarda a impressão digital (SHA-256) de cada ficheiro e uma cópia do texto.
4. O `changes` volta a tirar as impressões digitais e mostra as linhas diferentes.
5. O [`SKILL.md`](skills/skill-label/SKILL.md) explica ao teu agente quando usar isto, o que ler e como te responder.

## Porque não peço só ao Claude?

Para uma skill pequena, pede. Medi isso em 26 exemplos de ataque que ela nunca tinha visto e 20 skills inofensivas com ar suspeito:

| | Ataques encontrados | Falsos alarmes |
|---|---|---|
| Primeira versão, só o script | 11 em 26 | 6 em 20 |
| Claude Opus 5.6 com a primeira versão | 26 em 26 | 6 em 20 |
| Claude Opus 5.6 sem ela | 26 em 26 | 1 em 20 |
| Claude Opus 5.6 com esta versão | 26 em 26 | 1 em 20 |

O modelo saiu-se melhor sem o meu detetor de ataques, por isso tirei a maior parte dele. Esta versão não o torna melhor a encontrar ataques, só deixou de atrapalhar. Ficou o que um modelo não tem por si: uma lista de tudo o que está instalado, a memória do que aprovaste e uma comparação exata. Os pormenores e os limites estão em [What I measured](docs/what-we-measured.md) (em inglês).

## Alternativas

Se queres uma análise automática a fundo, usa o [SkillSpector](https://github.com/NVIDIA/SkillSpector), da NVIDIA, ou o [skill-scanner](https://github.com/cisco-ai-defense/skill-scanner), da Cisco. Fazem muito mais verificações, podem juntar a opinião de um modelo e conseguem procurar pacotes com vulnerabilidades conhecidas. Se a tua equipa tem as skills num repositório, o [SkilLock](https://github.com/skills-lock/skil-lock) regista o que cada uma consegue fazer e comenta no pull request quando isso muda. O [skill-lock](https://github.com/SEORY0/skill-lock) é o mais parecido com este: um programa de terminal que também guarda hashes, mostra as diferenças, inclui plugins e hooks e pode avisar-te no início de uma sessão.

Este projeto é o pequeno, para o teu próprio computador, e é antes de mais uma skill: perguntas ao teu agente, e ele lê a mudança e explica-te o que significa.

## Porque fiz isto

Em abril de 2026, numa talk do Google Developer Groups com Filipe Cabaço, Team Leader na Supabase, eu tinha uma pergunta simples: que projeto devo pôr no GitHub para ter a melhor hipótese de arranjar emprego? A resposta foi desconfortável. Escrever código está a tornar-se uma commodity, e a pergunta certa é o que me torna difícil de substituir.

Escolhi a segurança em IA. As skills são quase todas ficheiros Markdown que acabam no contexto de um modelo, e quem controla o ficheiro pode tentar controlar o modelo. Preferi trabalhar nisso a fazer mais um clone do Trello.

Comecei por uma web app que procura prompt injection, escrita à mão e com testes primeiro, para aprender. A skill veio depois e foi feita com agentes de IA. A primeira versão era um grande detetor de ataques. Quando a medi, o modelo sozinho saía-se melhor, e recomecei só com a parte que servia para alguma coisa.

Tiago Sanina, estudante de Engenharia Informática em Beja

(A talk foi o ponto de partida. Nem o Filipe nem a Supabase participaram neste projeto.)

---

A web app original está no ramo [`web-app`](https://github.com/sanina13/skill-label/tree/web-app). Encontraste um problema? [Abre uma issue](https://github.com/sanina13/skill-label/issues), em português se quiseres, ou vê o [SECURITY.md](SECURITY.md) se for algo que não deva ser público. Para mexer no código, vê o [CONTRIBUTING.md](CONTRIBUTING.md).

[MIT](LICENSE) © 2026 Tiago Sanina
