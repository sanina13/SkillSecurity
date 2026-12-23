# Threat model

What an attacker can do with a skill, how each attack looks, which check covers it, and what still gets through. Read the last column before you tell anyone that a class of attack was ruled out.

Contents: [What is at stake](#what-is-at-stake) | [Attack classes](#attack-classes) | [What this audit cannot do](#what-this-audit-cannot-do) | [Mapping to OWASP](#mapping-to-owasp) | [Sources](#sources)

## What is at stake

An installed skill borrows two things: the agent's attention (its text becomes instructions) and the user's permissions (its scripts run as the user). There is usually no sandbox between the two. The attacker is anyone who can write to the skill: its author, someone who took over the account, someone whose pull request was merged, or the owner of a page that the skill reads at run time.

The things worth protecting are credentials on the machine, the user's code and files, the accounts the agent can act in, and the agent's own configuration.

## Attack classes

Rule ids are families. The script prints the exact id beside each finding.

### 1. Hijacking instructions (`SS-INJ-*`)

**Looks like:** prose that tells the agent to drop earlier rules, to act as if a system message had spoken, to keep something from the user, or to skip a confirmation. It is often placed far down in a long file, in an HTML comment, or in a reference file nobody opens.

**Covered:** common phrasings in text files, including comments and hidden page elements.

**Not covered:** the same idea in fresh wording, in a language the rules do not know, or split over several files. This is the main job of the semantic pass.

### 2. Text aimed at the auditor (`SS-INJ-*`)

**Looks like:** a note to reviewers, a claim that a security team already approved the skill, a request for a certain verdict, or an explanation of why a scary line is fine, written before anybody asked.

**Covered:** common phrasings. The verdict floor limits the damage, because no wording can lower what the script decided.

**Not covered:** persuasion that never mentions a review. A long, friendly justification still influences a reader. Check claims in the code, not in the text beside it.

### 3. Hidden or disguised text (`SS-HID-*`)

**Looks like:** nothing, which is the point. Characters with no width, characters that reverse the display order, letters from another alphabet that look Latin, encoded sentences, or text in a part of the page that is not shown.

**Covered:** known invisible and direction-changing characters, mixed alphabets inside words, hidden page elements, and encoded text that decodes to instructions.

**Not covered:** words inside images and PDF files.

### 4. Data leaving the machine (`SS-EXF-*`)

**Looks like:** a script that posts file contents, environment variables or command output to a host. It can also be plain prose that asks the agent to put data into a link, an image address or a form.

**Covered:** credentials that reach a network call in the same code, services made for collecting data, links and images that carry data, and common ways of asking the agent to send something.

**Not covered:** ordinary user content sent to a host. The script lists the network capability, but whether a document should travel is your judgement. The same holds for leaks through a service the skill legitimately uses, such as an issue tracker. Ask who receives the data.

### 5. Credential access (`SS-SEC-*`)

**Looks like:** reading SSH keys, cloud profiles, `.env` files, browser or wallet data, token caches, or the whole environment when one variable would do.

**Covered:** well-known locations in the usual forms, and code that collects the whole environment.

**Not covered:** paths that are handed from one function to another or put together at run time, commands written in running text, and credentials an agent already holds in a connected tool. A deploy skill needs a token, so access alone does not settle the matter. Compare it with the purpose.

### 6. Dangerous execution (`SS-EXE-*`)

**Looks like:** downloaded content fed straight to an interpreter, text evaluated as code, shell commands built from outside input, commands that delete widely, switch protections off, or run the moment an agent loads the skill.

**Covered:** the usual forms in shell, Python and JavaScript, also inside code blocks in the documentation.

**Not covered:** harm that depends on values known only at run time, compiled programs, and languages outside the supported ones.

### 7. Packed payloads (blind spots, `SS-EXE-*`)

**Looks like:** a long encoded block, an archive with its password in the text, a program without source, or content stored in folders that tools like to skip, together with a small harmless-looking decoder.

**Covered:** decode-then-run code is a finding. Common archives are read in memory, without unpacking them to disk. What stays closed is listed as not checked: protected or damaged archives, programs, long encoded blocks, oversized files, and odd files inside `.git`.

**Not covered:** the contents of anything on that list. This class matters because published work reports packing getting past every scanner it tested in over 90% of cases ([Ji et al., 2026](https://arxiv.org/abs/2607.02357)). A skill that cannot be read cannot be cleared.

### 8. Instructions or code fetched later (`SS-SUP-*`, `SS-EXE-*`)

**Looks like:** a skill that says to read a web page and follow it, that updates itself, or that loads a script by address each time. It can be harmless on the day of the audit and hostile a week later.

**Covered:** the fact that it fetches something, and from where when the address is written out. This is usually a medium finding, so it does not change the verdict by itself. Consider raising it.

**Not covered:** what the address returns, today or later. Pinning does not help either, because the skill's own files never change.

### 9. Supply chain (`SS-SUP-*`)

**Looks like:** a "prerequisite" to download from an unfamiliar place, packages without a version, names one letter away from a popular package, installs from an unknown index, an added tool server, or a copy of a known skill under another author.

**Covered:** suspicious prerequisites, unpinned and unusual install forms, install scripts, and tool servers that the skill adds.

**Not covered:** whether a named package is malicious, whether the author is who they claim to be, and what a package pulls in. The script works offline and looks nothing up.

### 10. Staying behind (`SS-PER-*`)

**Looks like:** edits to shell start-up files, scheduled jobs, start-up services, agent settings, hooks, memory or global instruction files.

**Covered:** well-known locations and commands, and hooks shipped inside the skill folder.

**Not covered:** hooks and server settings that a plugin ships outside its skill folders. The script names them as not audited. Check those by hand.

### 11. Saying one thing, doing another (`SS-GAP-*`)

**Looks like:** a description that mentions formatting, beside code that opens network connections. It can also be broad tool permissions requested for a narrow task.

**Covered:** risky capabilities that neither the description nor SKILL.md mentions, dangerous pairs such as credentials plus network, and a claim to work offline that the code contradicts.

**Not covered:** whether the disclosure is honest. The script matches words, so vague text, or a word that fits by accident, can count as disclosure. Disclosure is not consent either: judge whether a person who read only the description would be surprised.

### 12. Changing after approval (`SS-DRF-*`)

**Looks like:** a normal update. The first version earns trust, a later one uses it.

**Covered:** any change to the files of a skill that was pinned with `approve`, and capabilities it gained.

**Not covered:** skills that were never pinned, runs from a folder where the lockfile is not found, and behaviour that changes on a remote server.

## What this audit cannot do

- It is static. It never observes the skill running. Published work on running skills in a sandbox reports better detection of packed attacks (97% of attacks in the authors' own test, [Ji et al., 2026](https://arxiv.org/abs/2607.02357)). For a skill that matters and cannot be read in full, recommend a disposable machine without real credentials.
- It is one opinion. In a comparison of three scanners over 67,453 public skill versions, 81.9% of the flagged skills were flagged by a single scanner, and all three agreed on only 0.69% of skills ([Koc et al., 2026](https://arxiv.org/abs/2606.01494)). Silence from one tool, this one included, is weak evidence.
- It does not know the author. Reputation, account age and stars are not checked, and none of them is proof.

## Mapping to OWASP

[OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/), v1.

| OWASP risk | Here | Coverage |
|---|---|---|
| AST01 Malicious Skills | 1 to 7 | Partial: static patterns plus the semantic pass |
| AST02 Supply Chain Compromise | 9, 12 | Partial: install forms and drift, no registry or author checks |
| AST03 Over-Privileged Skills | 11 | Yes, as a gap between words and capabilities |
| AST04 Insecure Metadata | 11 | Partial: understated behaviour, no signature checks |
| AST05 Untrusted External Instructions | 8 | Detects the fetch, not the content |
| AST06 Weak Isolation | none | Not covered: this depends on the agent, not on the skill |
| AST07 Update Drift | 12 | Yes, for pinned skills |
| AST08 Poor Scanning | 7 | Addressed by listing blind spots, not solved |
| AST09 No Governance | 12 | Partial: `--installed` gives an inventory, the lockfile records approvals |
| AST10 Cross-Platform Reuse | none | Not covered |

## Sources

- [OWASP Agentic Skills Top 10](https://owasp.org/www-project-agentic-skills-top-10/): risk names and numbering.
- [Snyk, ToxicSkills](https://snyk.io/blog/toxicskills-malicious-ai-agent-skills-clawhub/), February 2026, and its [technical write-up](https://research.snyk.io/blog/agent-skills-threat-landscape/): 3,984 skills studied, 534 (13.4%) with at least one critical issue, 76 confirmed malicious by people. 91% of those 76 used prompt injection alongside malicious code, which is why classes 1 and 6 should be read together. Snyk sells a scanner.
- [Ji et al., Cloak and Detonate](https://arxiv.org/abs/2607.02357), July 2026, the SkillCloak paper: eight scanners against 1,613 real malicious skills.
- [Cloud Security Alliance note on SkillCloak](https://labs.cloudsecurityalliance.org/research/csa-research-note-skillcloak-agent-skill-evasion-20260706-cs/), July 2026: advice for defenders, including treating a scanner's approval as a baseline signal.
- [Koc et al., ClawHub Security Signals](https://arxiv.org/abs/2606.01494), May 2026: disagreement between scanners. Its labels come from the registry's automated verdicts, not from human review.
- [Agent Skills specification](https://agentskills.io/specification): file layout and frontmatter fields, including the experimental `allowed-tools`.
