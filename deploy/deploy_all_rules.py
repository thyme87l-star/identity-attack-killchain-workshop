"""
Sentinel Analytics Rule 一括デプロイスクリプト
Identity Attack Kill Chain Workshop の全検知ルールを Sentinel にデプロイする。

使用方法:
    python deploy_all_rules.py \
        --subscription-id <sub-id> \
        --resource-group <rg> \
        --workspace-name <ws>

前提条件:
    - az login 済み、または azure-identity で認証可能
    - Log Analytics Contributor 以上の権限
    - pip install azure-identity requests
"""

import argparse
import json
import os
import sys
import uuid
from pathlib import Path

try:
    from azure.identity import DefaultAzureCredential
except ImportError:
    print("ERROR: azure-identity パッケージが必要です。 pip install azure-identity")
    sys.exit(1)

import requests

# === ルール定義 ===
RULES = [
    # Phase 1: Device Code Phishing
    {
        "file": "kql/phase1-device-code/device-code-signin.kql",
        "displayName": "Device Code サインイン検知",
        "severity": "Informational",
        "tactics": ["InitialAccess", "CredentialAccess"],
        "techniques": ["T1528", "T1566.002"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase1-device-code/device-code-graph-recon.kql",
        "displayName": "Device Code + Graph API 偵察相関",
        "severity": "High",
        "tactics": ["InitialAccess", "CredentialAccess", "Discovery"],
        "techniques": ["T1528", "T1087.004", "T1114.002"],
        "query_frequency": "PT1H",
        "query_period": "PT2H",
    },
    # Phase 2: OAuth Consent Phishing
    {
        "file": "kql/phase2-oauth-consent/oauth-consent-sensitive-scopes.kql",
        "displayName": "不審な OAuth アプリへの同意付与検知",
        "severity": "High",
        "tactics": ["InitialAccess", "CredentialAccess"],
        "techniques": ["T1566.002", "T1528"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase2-oauth-consent/oauth-unverified-app-signin.kql",
        "displayName": "未検証 OAuth アプリへのサインイン検知",
        "severity": "Medium",
        "tactics": ["CredentialAccess"],
        "techniques": ["T1528"],
        "query_frequency": "PT1H",
        "query_period": "PT24H",
    },
    {
        "file": "kql/phase2-oauth-consent/oauth-graph-recon.kql",
        "displayName": "OAuth 経由の Graph API 偵察パターン検知",
        "severity": "High",
        "tactics": ["CredentialAccess", "Discovery"],
        "techniques": ["T1528", "T1087.004"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase2-oauth-consent/oauth-rapid-sp-consent.kql",
        "displayName": "高速 SP 作成 + OAuth 同意付与コンボ検知",
        "severity": "High",
        "tactics": ["Persistence", "CredentialAccess"],
        "techniques": ["T1098.001", "T1528"],
        "query_frequency": "PT1H",
        "query_period": "PT2H",
    },
    {
        "file": "kql/phase2-oauth-consent/oauth-mail-send-grant.kql",
        "displayName": "Mail.Send 権限を持つ新規 OAuth アプリ検知",
        "severity": "High",
        "tactics": ["CredentialAccess", "Persistence"],
        "techniques": ["T1098.001", "T1528"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
    # Phase 3: AiTM Phishing
    {
        "file": "kql/phase3-aitm/aitm-non-browser-ua.kql",
        "displayName": "非ブラウザ UserAgent での Office アプリアクセス",
        "severity": "High",
        "tactics": ["CredentialAccess", "DefenseEvasion"],
        "techniques": ["T1539", "T1550"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase3-aitm/aitm-ip-switch.kql",
        "displayName": "同一ユーザー短時間 IP 切替",
        "severity": "High",
        "tactics": ["CredentialAccess", "DefenseEvasion"],
        "techniques": ["T1539", "T1550"],
        "query_frequency": "PT5M",
        "query_period": "PT30M",
    },
    {
        "file": "kql/phase3-aitm/aitm-ua-switch.kql",
        "displayName": "UserAgent 突変（ブラウザ → 非ブラウザ）",
        "severity": "Medium",
        "tactics": ["CredentialAccess"],
        "techniques": ["T1539", "T1550"],
        "query_frequency": "PT1H",
        "query_period": "PT3H",
    },
    {
        "file": "kql/phase3-aitm/aitm-sfa-noncompliant.kql",
        "displayName": "SFA + 非準拠デバイスでの機微アプリアクセス",
        "severity": "Medium",
        "tactics": ["DefenseEvasion"],
        "techniques": ["T1550", "T1556"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase3-aitm/aitm-azure-ip-signin.kql",
        "displayName": "Azure インフラ IP からの Office サインイン",
        "severity": "Medium",
        "tactics": ["InitialAccess", "CredentialAccess"],
        "techniques": ["T1566", "T1539"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
    # Phase 4: Teams + LOLBins
    {
        "file": "kql/phase4-teams-lolbins/lolbins-programdata-exe.kql",
        "displayName": "非標準 ProgramData パスからの EXE 実行",
        "severity": "Medium",
        "tactics": ["DefenseEvasion", "Execution"],
        "techniques": ["T1574", "T1036"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase4-teams-lolbins/lolbins-winrm-lateral.kql",
        "displayName": "WinRM 横展開検知",
        "severity": "Medium",
        "tactics": ["LateralMovement"],
        "techniques": ["T1021.006"],
        "query_frequency": "PT1H",
        "query_period": "PT2H",
    },
    {
        "file": "kql/phase4-teams-lolbins/lolbins-rclone-exfil.kql",
        "displayName": "Rclone / クラウド窃取ツール検知",
        "severity": "High",
        "tactics": ["Exfiltration"],
        "techniques": ["T1567", "T1048"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
    # Phase 5: Phone Link MFA Hijack
    {
        "file": "kql/phase5-phone-link/phone-link-ps-access.kql",
        "displayName": "Phone Link データアクセス via PowerShell",
        "severity": "High",
        "tactics": ["CredentialAccess", "Collection"],
        "techniques": ["T1111", "T1005"],
        "query_frequency": "PT5M",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase5-phone-link/phone-link-memory-access.kql",
        "displayName": "Add-Type によるメモリアクセス API コンパイル",
        "severity": "High",
        "tactics": ["CredentialAccess", "Execution"],
        "techniques": ["T1111", "T1059.001"],
        "query_frequency": "PT5M",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase5-phone-link/phone-link-db-access.kql",
        "displayName": "Phone Link 通知 DB ファイル変更",
        "severity": "High",
        "tactics": ["CredentialAccess"],
        "techniques": ["T1111"],
        "query_frequency": "PT5M",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase5-phone-link/phone-link-network-exfil.kql",
        "displayName": "Phone Link プロセス接触 + ネットワーク活動",
        "severity": "High",
        "tactics": ["Exfiltration", "CredentialAccess"],
        "techniques": ["T1041", "T1111"],
        "query_frequency": "PT5M",
        "query_period": "PT1H",
    },
    {
        "file": "kql/phase5-phone-link/phone-link-dns-exfil.kql",
        "displayName": "DNS 窃取パターン検知",
        "severity": "Medium",
        "tactics": ["Exfiltration"],
        "techniques": ["T1048.003"],
        "query_frequency": "PT1H",
        "query_period": "PT1H",
    },
]

API_VERSION = "2024-09-01"


def get_token():
    credential = DefaultAzureCredential()
    token = credential.get_token("https://management.azure.com/.default")
    return token.token


def deploy_rule(token, sub_id, rg, ws, rule_def, repo_root):
    kql_path = repo_root / rule_def["file"]
    if not kql_path.exists():
        print(f"  SKIP: {rule_def['file']} not found")
        return False

    query = kql_path.read_text(encoding="utf-8")
    # Strip comment lines for the rule query
    query_lines = [line for line in query.split("\n") if not line.strip().startswith("//")]
    query_clean = "\n".join(query_lines).strip()

    rule_id = str(uuid.uuid5(uuid.NAMESPACE_DNS, rule_def["displayName"]))
    url = (
        f"https://management.azure.com/subscriptions/{sub_id}"
        f"/resourceGroups/{rg}"
        f"/providers/Microsoft.OperationalInsights/workspaces/{ws}"
        f"/providers/Microsoft.SecurityInsights/alertRules/{rule_id}"
        f"?api-version={API_VERSION}"
    )

    body = {
        "kind": "Scheduled",
        "properties": {
            "displayName": rule_def["displayName"],
            "description": f"Identity Attack Kill Chain Workshop - {rule_def['file']}",
            "severity": rule_def["severity"],
            "enabled": True,
            "query": query_clean,
            "queryFrequency": rule_def["query_frequency"],
            "queryPeriod": rule_def["query_period"],
            "triggerOperator": "GreaterThan",
            "triggerThreshold": 0,
            "suppressionDuration": "PT5H",
            "suppressionEnabled": False,
            "tactics": rule_def.get("tactics", []),
            "techniques": rule_def.get("techniques", []),
        },
    }

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    resp = requests.put(url, headers=headers, json=body)
    if resp.status_code in (200, 201):
        print(f"  OK: {rule_def['displayName']}")
        return True
    else:
        print(f"  FAIL ({resp.status_code}): {rule_def['displayName']}")
        print(f"    {resp.text[:200]}")
        return False


def main():
    parser = argparse.ArgumentParser(description="Deploy Sentinel Analytics Rules")
    parser.add_argument("--subscription-id", required=True)
    parser.add_argument("--resource-group", required=True)
    parser.add_argument("--workspace-name", required=True)
    parser.add_argument("--dry-run", action="store_true", help="List rules without deploying")
    args = parser.parse_args()

    repo_root = Path(__file__).parent.parent

    if args.dry_run:
        print(f"Dry run — {len(RULES)} rules would be deployed:")
        for r in RULES:
            kql_path = repo_root / r["file"]
            exists = "✓" if kql_path.exists() else "✗"
            print(f"  [{exists}] {r['severity']:15s} {r['displayName']}")
        return

    print(f"Deploying {len(RULES)} rules to {args.workspace_name}...")
    token = get_token()

    ok, fail = 0, 0
    for r in RULES:
        if deploy_rule(token, args.subscription_id, args.resource_group, args.workspace_name, r, repo_root):
            ok += 1
        else:
            fail += 1

    print(f"\nDone: {ok} deployed, {fail} failed")


if __name__ == "__main__":
    main()
