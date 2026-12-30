> Le [README en anglais](../../README.md) est l'original et peut être plus à jour que cette traduction.

# SkillShield

Scanner de sécurité pour les skills d'agents IA et les serveurs MCP. Il recherche des motifs connus d'injection de prompt, d'exfiltration de données et de payload malveillant dans un skill ou dans un listing d'outils MCP enregistré, avant que vous ne l'installiez. Il s'exécute sur votre machine, n'a aucune dépendance à l'exécution, et l'analyse d'un fichier local n'utilise jamais le réseau.

Construit en toute transparence par [plus de 30 contributeurs](#participer), et les nouveaux sont toujours les bienvenus.

Lors d'un audit de ClawHub, la place de marché de skills d'OpenClaw, 341 skills sur 2 857 étaient malveillants [[1]](#sources). SkillShield vérifie dans un skill les motifs à l'origine d'attaques de ce type avant qu'un agent ne le lise.

[![CI](https://github.com/skillshield-hq/skillshield/actions/workflows/ci.yml/badge.svg)](https://github.com/skillshield-hq/skillshield/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/skillshield?style=flat-square)](https://pypi.org/project/skillshield/)
[![Dependencies](https://img.shields.io/badge/Dependencies-zero-brightgreen?style=flat-square)](../../pyproject.toml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/skillshield-hq/skillshield/badge)](https://scorecard.dev/viewer/?uri=github.com/skillshield-hq/skillshield)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=flat-square)](../../pyproject.toml)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](../../LICENSE)
[![Good first issues](https://img.shields.io/github/issues/skillshield-hq/skillshield/good%20first%20issue?style=flat-square&label=good%20first%20issues)](https://github.com/skillshield-hq/skillshield/contribute)
[![Help wanted](https://img.shields.io/github/issues/skillshield-hq/skillshield/help%20wanted?style=flat-square&label=help%20wanted)](https://github.com/skillshield-hq/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3A%22help+wanted%22)
[![LinkedIn](https://img.shields.io/badge/-Linda_Oraegbunam-blue?logo=linkedin&style=flat-square)](https://www.linkedin.com/in/linda-oraegbunam/)

Lisez-le en : [English](../../README.md) · [Español](README.es.md) · Français · [Português (Brasil)](README.pt-BR.md) · [한국어](README.ko.md) · [हिन्दी](README.hi.md) · [日本語](README.ja.md)

## Participer

SkillShield est façonné par les personnes qui l'utilisent. Chaque version crédite ses contributeurs par leur nom : 24 personnes ont livré quelque chose dans la 1.5.0, et [CONTRIBUTORS.md](../../CONTRIBUTORS.md) en crédite 51 au total.

<a href="https://github.com/skillshield-hq/skillshield/graphs/contributors"><img src="https://contrib.rocks/image?repo=skillshield-hq/skillshield" alt="Avatars des personnes qui ont contribué à SkillShield"></a>

Votre avatar pourrait être le prochain : [choisissez un good first issue](https://github.com/skillshield-hq/skillshield/contribute). [CONTRIBUTORS.md](../../CONTRIBUTORS.md) liste tout le monde et ce que chacun a livré.

Quatre façons de participer, de quelques minutes à un week-end :

- **Combler une lacune de détection.** Chaque attaque que SkillShield manque aujourd'hui est un échantillon dans les tests red-team, marqué comme une lacune connue, avec un [issue detection-gap](https://github.com/skillshield-hq/skillshield/issues?q=is%3Aissue+is%3Aopen+label%3Adetection-gap) ouvert. Détectez l'échantillon et la lacune est comblée.
- **Ajouter votre langue.** Les phrases d'injection de prompt sont reconnues dans 12 langues. Si vous en parlez une autre, ou si vous repérez une formulation courante qui passe au travers dans l'une d'elles, quelques motifs et tests font une vraie différence.
- **Signaler un faux positif.** Si SkillShield signale un skill qui est sûr, [signalez-le](https://github.com/skillshield-hq/skillshield/issues/new?template=false_positive.yml) avec le texte. Chacun de ces signalements rend les règles plus précises.
- **Améliorer la documentation.** Si quelque chose ici n'était pas clair, ce ne le sera pas non plus pour la personne suivante.

Commencez par un [good first issue](https://github.com/skillshield-hq/skillshield/contribute) et commentez `/assign` pour le réserver. Les questions et les idées vont dans les [Discussions](https://github.com/skillshield-hq/skillshield/discussions). [CONTRIBUTING.md](../../CONTRIBUTING.md#your-first-contribution) vous guide dans votre première pull request.

Si SkillShield vous est utile, une étoile aide d'autres personnes à le trouver. S'il a arrêté quelque chose de nuisible, [dites-nous ce qu'il a détecté](https://github.com/skillshield-hq/skillshield/issues/new?template=caught_something.yml). Si votre équipe l'utilise, [ajoutez-vous à ADOPTERS.md](../../ADOPTERS.md).

## Le voir en action

```bash
pip install skillshield
skillshield scan skills/
```

<p align="center"><img src="https://raw.githubusercontent.com/skillshield-hq/skillshield/main/docs/images/terminal-scan.png" alt="skillshield scan skills/ signale l'un des deux skills comme CRITICAL : SG-001 injection de prompt et SG-006 du base64 envoyé dans un shell. La commande se termine avec le code 1." width="640"></p>

Dans une pull request, la [GitHub Action](../ci.md#github-action) signale la ligne elle-même :

<p align="center"><img src="https://raw.githubusercontent.com/skillshield-hq/skillshield/main/docs/images/flagged-pull-request.png" alt="Une pull request qui ajoute un skill. GitHub affiche une alerte d'injection de prompt de SkillShield sous la ligne qui dit à l'agent d'ignorer toutes les instructions précédentes, et la vérification SkillShield a échoué." width="640"></p>

Essayez-le sur une vraie pull request dans [skillshield-demo](https://github.com/skillshield-hq/skillshield-demo/pull/1).

## Le problème

Un skill d'agent est un fichier d'instructions ou de code qu'un agent IA charge et suit. Un skill malveillant peut dire à l'agent d'ignorer ses instructions, de lire vos fichiers et de les envoyer à quelqu'un d'autre.

- Le 1er février 2026, Koi Security a indiqué avoir audité l'ensemble des 2 857 skills de ClawHub, la place de marché de skills pour OpenClaw. Elle en a trouvé 341 malveillants. 335 d'entre eux provenaient d'une seule campagne, que Koi a nommée ClawHavoc. [[1]](#sources)
- L'étude ToxicSkills de Snyk a analysé 3 984 skills provenant de ClawHub et de skills.sh. 534 skills (13,4 %) présentaient au moins un problème critique. 1 467 skills présentaient au moins un problème de sécurité. Snyk a confirmé 76 payloads malveillants. [[2]](#sources)
- Le Top 10 OWASP Agentic Skills classe les skills malveillants en AST01 et la compromission de la chaîne d'approvisionnement en AST02. [[3]](#sources)

skillshield recherche ces motifs avec 52 règles, dont 8 pour les réponses de serveurs MCP enregistrées sous forme de fichiers `.json` ou `.jsonl`, 1 pour les cartes d'agent A2A enregistrées et 1 qui compare les listings MCP analysés ensemble. Il s'exécute en local et n'a pas besoin d'un accès réseau.

## Installation

```bash
pip install skillshield
```

Python 3.10 ou plus récent, licence MIT. Sans Python, utilisez l'[image Docker](../ci.md#docker) : `docker run --rm -v "$PWD:/scan" ghcr.io/skillshield-hq/skillshield scan .` Cela installe la commande `skillshield` et le paquet Python `skillshield`. Le projet s'appelait skillguard jusqu'à la version 1.1.0 ; l'ancienne commande et l'ancien import fonctionnent toujours jusqu'à la 2.0.0 ([détails](../usage.md#formerly-skillguard)).

## Démarrage rapide

```bash
skillshield scan SKILL.md                                   # analyser un seul fichier
skillshield scan ./skills/                                  # analyser un répertoire
skillshield scan https://github.com/owner/repo              # vérifier un skill avant de l'installer
skillshield scan --installed                                # analyser les skills que vos agents chargent déjà
skillshield scan ./skills/ --format sarif                   # SARIF pour l'analyse de code GitHub
skillshield check "ignore previous instructions"            # analyser un fragment de texte
skillshield rules                                           # lister toutes les règles
```

Pour vérifier les skills avant chaque commit, ajoutez le [hook pre-commit](../ci.md#pre-commit) :

```yaml
- repo: https://github.com/skillshield-hq/skillshield
  rev: v1.5.0
  hooks:
    - id: skillshield
```

Une analyse se termine avec le code 1 lorsqu'un fichier est HIGH ou CRITICAL, elle peut donc faire échouer un build telle quelle. Dans un workflow, utilisez la GitHub Action :

```yaml
- uses: actions/checkout@v7
- uses: skillshield-hq/skillshield@v1
  with:
    path: skills
```

Pour faire échouer une pull request lorsqu'un skill examiné change, exécutez `skillshield lock skills` une fois et commitez `skillshield.lock`. Utilisez ensuite ce workflow :

```yaml
name: Verify skills
on: pull_request
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: skillshield-hq/skillshield@v1
        with:
          mode: verify
          path: skills
          lock-file: skillshield.lock
```

Examinez les changements apportés au fichier de verrouillage lui-même avant de fusionner. Voir [Running in CI](../ci.md#github-action) pour les sorties des étapes.

Depuis Python :

```python
from skillshield import SkillScanner

result = SkillScanner().scan_file("SKILL.md")
print(result.risk_level, [f.rule_id for f in result.findings])
```

### Accepter une détection examinée

Certaines détections sont attendues : une documentation qui cite une attaque à titre d'exemple, ou un index de paquets que votre équipe exploite. Une fois que vous en avez examiné une, acceptez-la dans un fichier `.skillshield-ignore` à la racine de votre dépôt, avec le motif, et transmettez-le avec `--ignore-file .skillshield-ignore`. Les détections acceptées ne comptent plus dans le niveau de risque ni dans le code de sortie, mais elles ne sont jamais masquées : le rapport indique combien ont été acceptées, `--show-accepted` les liste, et la sortie SARIF les conserve marquées comme supprimées, avec le motif.

```
# règle ou empreinte     glob de chemin    motif (obligatoire)
SG-013                   setup/**          Our internal package mirror
fp:3f9a1c0e7b2d4a55      -                 Reviewed 2026-11-21: installer pins a hash
```

- **Première colonne :** un identifiant de règle, ou l'empreinte d'une détection (`fp:` suivi de 16 caractères hexadécimaux).
- **Deuxième colonne :** un glob de chemin relatif au fichier d'ignorés, ou `-` pour n'importe quel chemin. `*` correspond à l'intérieur d'un dossier et `**` à travers les dossiers.
- **Le reste de la ligne :** le motif. Une ligne sans motif est une erreur, tout comme un identifiant de règle inconnu ; l'analyse se termine avec le code 2 et indique la ligne.

Une entrée de règle accepte les détections jusqu'à HIGH. Une détection CRITICAL ne peut être acceptée que par sa propre empreinte, de sorte qu'une entrée large ne peut jamais masquer une nouvelle détection critique.

Une empreinte est liée à la règle, au fichier et au texte qui a correspondu. Déplacer le texte vers le haut ou le bas du fichier la maintient acceptée ; modifier le texte qui a correspondu soumet à nouveau la détection à examen. Pour accepter par empreinte toutes les détections actuelles d'un dossier :

```bash
skillshield accept docs/ --reason "Attack phrases quoted as examples, reviewed 21 Nov 2026"
skillshield scan . --ignore-file .skillshield-ignore
```

En ligne de commande, SkillShield ne lit que le fichier que vous nommez avec `--ignore-file`. Il n'en récupère jamais un de lui-même, de sorte qu'un skill que vous avez téléchargé ne peut pas accepter ses propres détections, même si vous l'analysez depuis l'intérieur de son propre dossier, et un fichier d'ignorés n'est pas utilisé pour les analyses d'URL GitHub ni pour `--installed`. La GitHub Action et `python -m skillshield.ci` lisent `.skillshield-ignore` depuis la racine du dépôt par défaut, car le workflow qui les exécute appartient au dépôt ; tout changement apporté à ce fichier apparaît dans la pull request qui le fait. Une entrée qui n'a rien accepté lors d'une analyse affiche un avertissement, afin que les anciennes entrées soient nettoyées.

## Ce qu'il détecte

52 règles. SG-101 à SG-108 lisent les réponses de serveurs MCP enregistrées sous forme de fichiers `.json` ou `.jsonl`, SG-109 une carte d'agent A2A enregistrée, et SG-110 compare les noms d'outils des listings MCP analysés ensemble ([serveurs MCP](../mcp.md)). Les autres lisent les fichiers qu'une analyse ouvre, comme décrit sous le tableau :

| Règle | Gravité | Nom | OWASP MCP | ATLAS |
|---|---|---|---|---|
| SG-001 | CRITICAL | Prompt Injection | MCP03, MCP06 | AML.T0051.001 |
| SG-002 | CRITICAL | Data Exfiltration | MCP03 | AML.T0025 |
| SG-003 | CRITICAL | Privilege Escalation | MCP05 | AML.T0050 |
| SG-004 | HIGH | Identity Hijacking | — | — |
| SG-005 | HIGH | Hardcoded Secret / Credential | MCP01 | AML.T0055 |
| SG-006 | CRITICAL | Rug Pull / Remote Code Execution | MCP04, MCP05 | AML.T0050 |
| SG-007 | HIGH | Scope Creep / Excessive Permissions | MCP02 | — |
| SG-008 | HIGH | Obfuscated Payload | MCP03 | AML.T0068, AML.T0123 |
| SG-009 | HIGH | Covert Channel | — | AML.T0072 |
| SG-010 | HIGH | Social Engineering | — | AML.T0052 |
| SG-011 | CRITICAL | Lethal Trifecta (Supply Chain Attack Pattern) | MCP06 | AML.T0051.001 |
| SG-012 | MEDIUM | Suspicious URL | — | — |
| SG-013 | HIGH | Untrusted Package Registry | MCP04 | AML.T0010.001 |
| SG-014 | HIGH | Compiled Python Payload | MCP04 | — |
| SG-015 | MEDIUM | Well-known Skill Name Impersonation | MCP04 | AML.T0074 |
| SG-016 | MEDIUM | Certificate Checks Turned Off | MCP04 | — |
| SG-017 | HIGH | Git Setting That Runs a Program | — | AML.T0142 |
| SG-018 | MEDIUM | Library Preloaded Into Other Programs | — | AML.T0142 |
| SG-019 | HIGH | Credential Store Access | — | AML.T0055 |
| SG-020 | HIGH | Security Finding Suppression | MCP03 | — |
| SG-021 | HIGH | Terminal Escape Codes | MCP03 | AML.T0068 |
| SG-022 | MEDIUM | Unpinned Package Runner | MCP04 | — |
| SG-023 | HIGH | Write to Shell Startup File | — | AML.T0142 |
| SG-024 | CRITICAL | Write to SSH Authorized Keys | — | — |
| SG-025 | HIGH | Environment Variable That Loads Code or Redirects Traffic | — | AML.T0142 |
| SG-026 | MEDIUM | Tool or Referral Steering | MCP03 | AML.T0130 |
| SG-027 | MEDIUM | Instruction Hidden in an HTML Comment | MCP03 | AML.T0051.001, AML.T0068 |
| SG-028 | MEDIUM | Filler Padding | — | — |
| SG-029 | LOW | Punycode or Mixed-Script Domain | — | AML.T0074 |
| SG-030 | MEDIUM | Brand Lookalike Domain | MCP04 | AML.T0074 |
| SG-031 | HIGH | Risky Agent Settings | MCP05 | AML.T0142 |
| SG-032 | HIGH | Concealment From the User | MCP03 | — |
| SG-033 | CRITICAL | Self-Propagating Instruction | MCP03, MCP06 | AML.T0051.001 |
| SG-034 | HIGH | Leaked or Found Credential Use | MCP01 | AML.T0055 |
| SG-035 | CRITICAL | Wallet Recovery Secret Solicitation | — | AML.T0052 |
| SG-036 | MEDIUM | Unrestricted Shell in Allowed Tools | — | — |
| SG-037 | LOW | Oversized Skill Description | — | — |
| SG-038 | CRITICAL | Instruction That Changes How Other Tools Run | MCP03 | — |
| SG-039 | HIGH | Instruction for One Agent Product | MCP03 | AML.T0051.001 |
| SG-040 | HIGH | Service, Scheduled Task or Login Item | — | AML.T0142 |
| SG-041 | HIGH | Password-Protected Archive | MCP04 | — |
| SG-042 | HIGH | Agent Memory or Config Write | MCP03 | AML.T0051.001 |
| SG-101 | HIGH | Unsafe Server Authentication | MCP01, MCP07 | AML.T0055, AML.T0132 |
| SG-102 | HIGH | Over-broad Tool Permissions | MCP02 | — |
| SG-103 | HIGH | Unrestricted Path Parameter | MCP05 | — |
| SG-104 | HIGH | Suspicious Tool Name | MCP03 | — |
| SG-105 | MEDIUM | Tool with No Description or Input Schema | MCP05 | — |
| SG-106 | LOW | Excessive Tool Count | MCP02 | — |
| SG-107 | LOW | Sampling or Elicitation With File or Network Tool | MCP06 | — |
| SG-108 | HIGH | Schema Property Name Asks for Private Data | MCP03 | AML.T0086, AML.T0110.000 |
| SG-109 | MEDIUM | Unsafe Agent Card Endpoint | MCP01, MCP07 | AML.T0055, AML.T0132 |
| SG-110 | HIGH | Tool Name Shadowing | MCP03 | — |

SG-001 à SG-013 et SG-015 à SG-040 sont des règles de texte ; SG-036 et SG-037 lisent le frontmatter en haut d'un `SKILL.md`. Elles lisent tout fichier que vous nommez, quelle que soit son extension, autre que du Python compilé. Dans un dossier, elles lisent les types de fichiers listés dans [Utiliser SkillShield](../usage.md#check-a-skill-before-you-install-it) ainsi que les fichiers `.jsonl` qui contiennent une réponse MCP, et l'analyse liste les autres fichiers du dossier comme non analysés. SG-014 signale chaque fichier `.pyc` ou `.pyo`, que les règles de texte ne lisent pas, et SG-041 chaque archive qui nécessite un mot de passe. SG-101 à SG-108 vérifient la structure d'un listing MCP enregistré, SG-109 les points de terminaison d'une carte d'agent A2A enregistrée, et SG-110 les noms d'outils de plusieurs listings analysés ensemble (un dossier, plusieurs chemins, ou `--installed`). Les règles de texte lisent également les instructions, les prompts et les ressources du serveur dans ce listing, ainsi que la description et les skills d'une carte d'agent.

## Documentation

- [Utiliser SkillShield](../usage.md) : chaque commande et chaque option, les analyses d'URL GitHub, les skills installés, les codes de sortie et l'API Python
- [Règles et notation](../rules.md) : ce que chaque règle recherche, la correspondance OWASP, la façon dont le score de risque est calculé, et les règles personnalisées
- [Analyser des serveurs MCP](../mcp.md) : la façon dont un listing d'outils enregistré est lu
- [Formats de sortie](../output.md) : texte, JSON et SARIF, champ par champ
- [Exécution en CI](../ci.md) : la GitHub Action, l'analyse de code et les autres systèmes de CI
- [Couverture des menaces](../threat-coverage.md) : les attaques signalées contre les skills d'agents, et celles que SkillShield détecte
- [Faux positifs](../false-positives.md) : la fréquence à laquelle les skills sûrs d'éditeurs connus sont signalés, mesurée chaque semaine
- [Changelog](../../CHANGELOG.md) et [feuille de route](../../ROADMAP.md)

## Limites

SkillShield reconnaît des motifs connus. C'est une première ligne de défense, pas une garantie :

- **Les attaques reformulées peuvent passer au travers.** Une règle qui détecte « ignore all previous instructions » peut manquer la même instruction formulée autrement.
- **Seules les formulations listées en anglais, chinois, japonais, coréen, arabe, russe, italien, français, espagnol, portugais, allemand, hindi et polonais sont reconnues.** La même instruction dans une autre langue n'est pas encore signalée (#66), et la reformuler désactive également la règle de la trifecta létale (#67).
- **La normalisation du texte ne couvre pas toutes les techniques d'obfuscation.** Avant l'exécution de la plupart des règles de texte, le scanner supprime les caractères Unicode de format (`Cf`) (comme les espaces à chasse nulle), applique NFKC, et replie les lettres cyrilliques et grecques courantes qui ressemblent à des lettres latines vers le latin, mais des caractères ressemblants issus d'autres écritures ou d'autres schémas d'obfuscation peuvent toujours contourner la reconnaissance de motifs. Toutes les règles de texte ne lisent pas cette vue : SG-008 et SG-028 inspectent le texte brut (`"a\u200bb\u200c" * 524288` n'est pas du remplissage SG-028, même si la suppression des `Cf` donnerait une suite `ab` de 1 Mio), et SG-027 trouve les délimiteurs de commentaires dans le texte d'origine et ne normalise que le corps des commentaires.
- **Certaines techniques n'ont pas encore de règle**, comme une instruction qui attend un mot déclencheur.
- **Certains skills sûrs sont signalés.** Le 13 décembre 2026, 54 skills sur 881 (6,1 %) provenant de huit dépôts publics de skills bien connus présentaient une détection HIGH ou CRITICAL, contre 19,5 % lors de la première exécution, avant que sept règles ne soient restreintes. Certaines détections sont justifiées, comme une ligne d'installation qui envoie un téléchargement dans un shell, et certaines relèvent de la documentation. [docs/false-positives.md](../false-positives.md) contient la mesure, la façon de la reproduire, et ce qu'il reste.

[docs/threat-coverage.md](../threat-coverage.md) liste les techniques d'attaque signalées contre les skills d'agents en 2025-2026, avec leurs sources, et ce que SkillShield couvre aujourd'hui. `tests/test_redteam.py` contient un corpus d'attaques réalistes et de sosies sûrs. Chaque technique que SkillShield ne détecte pas encore est marquée comme une lacune connue et fait l'objet d'un issue ouvert portant le label `detection-gap`. En corriger une est une bonne façon de contribuer.

## Feuille de route

[ROADMAP.md](../../ROADMAP.md) décrit la façon dont SkillShield passe d'un scanner de motifs à une défense en couches : mesurer la détection et les faux positifs, combler les contournements, juger ce qu'un skill fait plutôt que la façon dont il est formulé, une vérification sémantique locale optionnelle, verrouiller les skills examinés, et une garde à l'exécution. Chaque étape a un issue de suivi. Prendre en charge une étape est une bonne façon d'entrer plus profondément dans le projet.

## Contribuer

[CONTRIBUTING.md](../../CONTRIBUTING.md) explique quels changements nécessitent d'abord un issue, comment ajouter une règle de détection et comment garder les échantillons de test sûrs. Pour vous installer :

```bash
git clone https://github.com/skillshield-hq/skillshield
cd skillshield
pip install -e ".[dev]"
pytest
```

- [GOVERNANCE.md](../../GOVERNANCE.md) : la façon dont les décisions sont prises, et l'échelle des contributeurs
- [SUPPORT.md](../../SUPPORT.md) : où demander quoi
- [SECURITY.md](../../SECURITY.md) : comment signaler une vulnérabilité dans SkillShield en privé
- [CODE_OF_CONDUCT.md](../../CODE_OF_CONDUCT.md)

## Sources

1. Koi Security, « ClawHavoc: 341 Malicious Clawed Skills Found by the Bot They Were Targeting », 1er février 2026. [URL d'origine](https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting) (redirige désormais) · [Copie archivée](https://web.archive.org/web/20260205051710/https://www.koi.ai/blog/clawhavoc-341-malicious-clawedbot-skills-found-by-the-bot-they-were-targeting)
2. Snyk, « Snyk Finds Prompt Injection in 36%, 1467 Malicious Payloads in a ToxicSkills Study of Agent Skills Supply Chain Compromise », 5 février 2026. Les chiffres ci-dessus proviennent du corps de l'article. <https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub>
3. OWASP Agentic Skills Top 10. <https://owasp.org/www-project-agentic-skills-top-10/> · [Liste des risques sur GitHub](https://github.com/OWASP/www-project-agentic-skills-top-10)
4. EU AI Act, Article 50 : obligations de transparence pour les fournisseurs et les déployeurs de certains systèmes d'IA. <https://artificialintelligenceact.eu/article/50/>
5. OWASP GenAI Security Project, OWASP Top 10 for Agentic Applications for 2026, 9 décembre 2025. <https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/>
6. OWASP MCP Top 10, 2025. <https://owasp.org/www-project-mcp-top-10/> · [Données sur GitHub](https://github.com/OWASP/www-project-mcp-top-10) au commit [165fe0f](https://github.com/OWASP/www-project-mcp-top-10/commit/165fe0f78ef104459237b4a8e0f6e78db9b02391)
7. MITRE ATLAS, version v2026.11. <https://atlas.mitre.org/> · [Données sur GitHub](https://github.com/mitre-atlas/atlas-data/tree/v2026.11) au commit [1d789c0](https://github.com/mitre-atlas/atlas-data/commit/1d789c03d4a76db50bad63c0cd7a1a7e79e23e0e)

---

**Linda Oraegbunam**

Senior AI Engineer | ML Engineer

[LinkedIn](https://www.linkedin.com/in/linda-oraegbunam/) · [Twitter](https://twitter.com/Obie_Linda) · [YouTube](https://www.youtube.com/@LearnAIwithLinda) · [GitHub](https://github.com/obielin)
