# MITRE ATT&CK マッピング

本ワークショップの検知ルールがカバーする MITRE ATT&CK テクニックの一覧です。

## カバレッジマトリックス

| Tactic | Technique ID | Technique Name | Phase | ルールファイル |
|---|---|---|---|---|
| Initial Access | T1566.002 | Phishing: Spearphishing Link | 1, 2, 3 | phase1/device-code-signin, phase2/oauth-consent-sensitive-scopes |
| Initial Access | T1566.003 | Phishing: Spearphishing via Service | 4 | phase4/lolbins-programdata-exe |
| Credential Access | T1528 | Steal Application Access Token | 1, 2 | phase1/device-code-*, phase2/oauth-* |
| Credential Access | T1539 | Steal Web Session Cookie | 3 | phase3/aitm-* |
| Credential Access | T1111 | Multi-Factor Authentication Interception | 5 | phase5/phone-link-* |
| Defense Evasion | T1550.001 | Use Alternate Authentication Material: Application Access Token | 1 | phase1/device-code-signin |
| Defense Evasion | T1550.004 | Use Alternate Authentication Material: Web Session Cookie | 3 | phase3/aitm-ip-switch |
| Defense Evasion | T1036 | Masquerading | 4 | phase4/lolbins-programdata-exe |
| Defense Evasion | T1574 | Hijack Execution Flow (DLL Side-Loading) | 4 | phase4/lolbins-programdata-exe |
| Discovery | T1087.004 | Account Discovery: Cloud Account | 1 | phase1/device-code-graph-recon |
| Collection | T1114.002 | Email Collection: Remote Email Collection | 1, 3 | phase1/device-code-graph-recon |
| Collection | T1005 | Data from Local System | 5 | phase5/phone-link-ps-access |
| Lateral Movement | T1021.006 | Remote Services: Windows Remote Management | 4 | phase4/lolbins-winrm-lateral |
| Lateral Movement | T1219 | Remote Access Software | 4 | (Quick Assist - native detection) |
| Exfiltration | T1567 | Exfiltration Over Web Service | 4 | phase4/lolbins-rclone-exfil |
| Exfiltration | T1048.003 | Exfiltration Over Alternative Protocol: DNS | 5 | phase5/phone-link-dns-exfil |
| Exfiltration | T1041 | Exfiltration Over C2 Channel | 5 | phase5/phone-link-network-exfil |
| Persistence | T1098.001 | Account Manipulation: Additional Cloud Credentials | 2 | phase2/oauth-rapid-sp-consent |

## タクティクス別サマリー

| Tactic | カバー数 |
|---|---|
| Initial Access | 2 |
| Credential Access | 3 |
| Defense Evasion | 4 |
| Discovery | 1 |
| Collection | 2 |
| Lateral Movement | 2 |
| Exfiltration | 3 |
| Persistence | 1 |
| **合計** | **18 テクニック** |
