# Identity Attack Kill Chain Workshop

5 つの最新 Identity 攻撃手法を体験し、KQL（Kusto Query Language）による Sentinel 検知ルールの開発スキルを習得するハンズオンワークショップの教材リポジトリです。

## 概要

| Phase | 攻撃手法 | MITRE ATT&CK | 検知ルール数 |
|---|---|---|---|
| 1 | Device Code Phishing | T1528, T1566.002, T1550.001 | 2 |
| 2 | OAuth Consent Phishing | T1566.002, T1528, T1098.001 | 5 |
| 3 | AiTM Phishing (Evilginx) | T1557, T1539, T1550.004 | 5 |
| 4 | Teams Impersonation + LOLBins | T1566.003, T1219, T1574, T1021.006, T1567 | 17 |
| 5 | Phone Link MFA Hijack | T1111, T1005, T1041, T1048.003 | 5 |
| **合計** | | **18 MITRE テクニック** | **34 ルール** |

## リポジトリ構成

```
├── README.md
├── LICENSE
├── kql/
│   ├── phase1-device-code/       # Phase 1: Device Code Phishing（2 ルール）
│   ├── phase2-oauth-consent/     # Phase 2: OAuth Consent Phishing（5 ルール）
│   ├── phase3-aitm/              # Phase 3: AiTM Phishing（5 ルール）
│   ├── phase4-teams-lolbins/     # Phase 4: Teams + LOLBins（3 ルール ※代表）
│   └── phase5-phone-link/        # Phase 5: Phone Link MFA Hijack（5 ルール）
├── deploy/
│   └── deploy_all_rules.py       # Sentinel 一括デプロイスクリプト
└── docs/
    └── mitre-mapping.md          # MITRE ATT&CK マッピング
```

## クイックスタート

### 1. 検知ルールの確認

各 Phase のフォルダに KQL ファイルが格納されています。Log Analytics ワークスペースで直接実行できます。

```bash
# 例: Phase 1 の Device Code サインイン検知
cat kql/phase1-device-code/device-code-signin.kql
```

### 2. Sentinel への一括デプロイ

```bash
# Azure 認証
az login

# 全ルールを一括デプロイ
python deploy/deploy_all_rules.py \
  --subscription-id <your-subscription-id> \
  --resource-group <your-rg> \
  --workspace-name <your-workspace>
```

### 3. デプロイ後の確認

1. **Sentinel** → **分析** → **アクティブなルール** で全ルールが Enabled であることを確認
2. 各ルールを「今すぐ実行」し、KQL が正常にパースされることを確認
3. 1-2 週間のチューニング期間で FP（誤検知）を確認

## 前提条件

- Microsoft Sentinel が有効な Log Analytics ワークスペース
- 以下のデータコネクタが有効であること:
  - Microsoft Entra ID (SigninLogs, AuditLogs)
  - Microsoft Defender for Endpoint (DeviceProcessEvents, DeviceNetworkEvents, DeviceEvents, DeviceFileEvents)
  - Microsoft Graph Activity Logs (MicrosoftGraphActivityLogs)
- Log Analytics Contributor 以上の RBAC 権限
- Python 3.8+ と `azure-identity`, `requests` パッケージ（デプロイスクリプト用）

## カスタマイズ

各 KQL ファイルはそのまま Sentinel Analytics Rule として利用できますが、環境に応じて以下をカスタマイズしてください:

- **除外リスト**: 正規の CLI ツール名、既知のアプリ ID 等
- **しきい値**: 検知の感度（例: 偵察コマンドのバースト数）
- **Severity**: 環境のリスクプロファイルに応じて調整

## MITRE ATT&CK カバレッジ

本ワークショップの検知ルールは以下の MITRE ATT&CK タクティクスをカバーしています:

- **Initial Access**: T1566.002, T1566.003
- **Credential Access**: T1528, T1539, T1111
- **Defense Evasion**: T1550.001, T1550.004, T1036, T1574
- **Discovery**: T1087.004
- **Collection**: T1114.002, T1005
- **Lateral Movement**: T1021.006, T1219
- **Exfiltration**: T1567, T1048.003, T1041
- **Persistence**: T1098.001

詳細は [docs/mitre-mapping.md](docs/mitre-mapping.md) を参照してください。

## ライセンス

MIT License — 詳細は [LICENSE](LICENSE) を参照してください。

## 注意事項

- 本リポジトリの攻撃手法・スクリプトは **教育・検証目的のみ** で使用してください
- 許可なく第三者のシステムに対して攻撃手法を実行することは法律で禁止されています
- 検知ルールは検証環境でテストした上で本番環境にデプロイしてください
