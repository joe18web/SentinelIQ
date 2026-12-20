# Hackday 2.0 / FOR04 compliance notes

Source reviewed: `official_problem_statements.pdf` (10 pages), especially the
participant guide on page 2 and FOR04 on page 9.

The guide says suggested features are guidance, not a mandatory checklist. It
asks participants to select one statement and include its ID in the submission;
the official submission form and deadlines still apply. The guide permits any
language, framework, or AI tool, says hardware is optional and software
simulations are accepted, and requires responsible data use. ForensicTech
prototypes must use dummy data; real credentials, OTPs, PINs, and confidential
evidence must not be collected.

The guide says a deployed link is optional and private repositories are
accepted when judges receive access. Participants retain ownership of their work.

| Official item | Type | Implementation / status | Verification |
|---|---|---|---|
| FOR04: suspicious account access may be hidden among ordinary logins | Problem statement | Addressed by a local authentication-event monitor | Scenario and rule tests |
| Analyze synthetic login logs | Suggested feature | Deterministic fictional scenarios and a synthetic event stream | Normal, brute-force, location/device scenario tests |
| Implement anomaly scoring | Suggested feature | Explainable rule findings and a 0–100 rule-based risk score | Brute-force and location/device assertions |
| Identify unusual attempts or location changes | Suggested feature | Brute-force, password-spraying, unusual-time, unfamiliar-device, and location-change rules | Rule-level tests and alert evidence checks |
| Evaluate false positives | Suggested feature | Not implemented yet; normal scenario is checked for zero alerts but this is not a full false-positive evaluation | Normal scenario test only |
| Use dummy / authorized non-sensitive data; do not collect credentials | Participant requirement | Built-in data is fictional; CSV/JSON importer rejects credential and confidential-evidence fields | Upload rejection test |
| Include the selected problem ID in the submission | Participant requirement | README identifies FOR04; team must include FOR04 in the official submission | Manual submission check |
| Submit a PPT (seven slides recommended) and follow official submission process | Participant requirement | Not part of this software change; team must prepare and submit separately | Manual submission check |

The PDF lists evaluation considerations (problem understanding, innovation,
technical implementation, usability, impact, scalability, and presentation
clarity), but does not publish numeric weights or a scoring rubric.
