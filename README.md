# FIN7 Adversary Emulation: Attack, Detect, Investigate

Static case file for a **simulated** intrusion against fictional **Premium Prints Pte. Ltd.**, a four-person Singapore 3D-printing startup. The exercise was CFCI coursework in December 2026: the same attack is written up from offense, Elastic detection, and Windows forensics.

This was not a real engagement. Premium Prints is not a real company. The page is an independent portfolio project and is not an official CFCI publication.

Canonical URL: [https://labs.codebykevin.dev/fin7-breach-lab/](https://labs.codebykevin.dev/fin7-breach-lab/)

## What’s on the page

- Network topology and a six-stage attack path, drawn as inline SVGs
- A filterable matrix of the same techniques across offense, SOC, and forensics
- A forensic timeline from `downloads/normalised_timeline.csv`, with the active window split out from earlier setup artefacts
- Six Elastic KQL rules rendered from `downloads/rules_export.ndjson`
- Eight lab screenshots, with a dialog for a closer look
- An ATT&CK Navigator layer (`downloads/attack-layer.json`, format 4.5, enterprise-attack 20.1)

The intrusion count on the hero is 14 techniques: 12 executed, and 2 log-clearing attempts that failed. The matrix has 19 rows. Beyond those 14 it includes pre-compromise OSINT (`T1591.004`, slate, not a host-detection gap) and four techniques that exist so the detection rules could be validated.

## Layout

```
index.html
styles.css
script.js
data/matrix.json
assets/evidence/          eight lab screenshots
downloads/
  rules_export.ndjson
  normalised_timeline.csv
  attack-layer.json
```

`normalised_timeline.csv` has the blank leading row and empty leading column removed. Event IDs 4103 and 4104 are labelled PowerShell Operational.

## Preview locally

From this directory:

```bash
python3 -m http.server 8080
```

Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/). Fetch calls for the matrix, the rules, and the timeline need HTTP. Opening `index.html` as a file will leave those blocks empty.

## Import the Navigator layer

In [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose **Open Existing Layer** and select `downloads/attack-layer.json`. The legend is in the file:

- Green — executed and detected
- Amber — executed, with a forensic artefact or only partial coverage
- Red — executed, and a blind spot
- Slate — attempted and failed, or present so a rule could be tested (including the rule that correctly stayed silent)

## Intentionally absent

Cohort and module identifiers, lab passwords, and copy-pasteable exploit command lines are not in this repo. Where a password has to be mentioned, the page says it is omitted. Screenshots are the original lab captures.

## Credits

[MITRE ATT&CK](https://attack.mitre.org/), [Olaf Hartong’s sysmon-modular](https://github.com/olafhartong/sysmon-modular), and [Eric Zimmerman’s EZ Tools](https://ericzimmerman.github.io/). Elastic, Kali, and the other product names belong to their owners.
