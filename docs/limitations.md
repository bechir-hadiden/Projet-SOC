# Limitations connues

## Active Response Windows (netsh) — non concluant

L'Active Response configurée côté Wazuh Manager (`location: defined-agent`, commande `netsh`) vise à bloquer automatiquement une tentative de brute force RDP détectée sur l'agent Windows.

**Problème rencontré** : l'hôte Windows (`win10-roberto` / `PC-BECHIR-01`) était rattaché à un domaine Active Directory externe (`lab.local`, contrôleur `SRV-DC01.lab.local`), utilisé pour un autre cours. La stratégie de groupe (GPO) de ce domaine imposait la négociation NLA (Network Level Authentication) au niveau système, ce qui interférait avec les tests de brute force RDP indépendamment de la configuration Wazuh.

**Décision** : ne pas modifier ce domaine externe (hors périmètre et hors contrôle du lab). L'Active Response reste donc configurée et documentée (voir `configs/wazuh/ossec.conf`), mais son déclenchement effectif sur cet hôte n'a pas pu être validé de façon concluante.

**Prochaine étape** : reproduire ce test sur une VM Windows isolée, sans appartenance à un domaine externe, pour valider le mécanisme indépendamment de cette contrainte.

## Modules non implémentés

- **pfSense/OPNsense** : segmentation réseau (zones LAN/DMZ) non mise en place, par choix de priorisation du temps sur la détection/corrélation plutôt que sur l'infrastructure réseau.
- **Active Directory dédié** : non implémenté dans cet environnement de lab (voir ci-dessus pour le domaine externe non lié à ce projet).
- **SOAR (Shuffle + TheHive)** : non implémenté — identifié comme perspective d'évolution pour automatiser la réponse à incident au-delà de l'Active Response native de Wazuh.
