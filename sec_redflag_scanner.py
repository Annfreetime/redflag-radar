#!/usr/bin/env python3
"""
RedFlagRadar (財報地雷雷達) - SEC EDGAR Automated Filing Scanner (Auto-healing)
"""

import json
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path

CWD = Path.cwd()
if (CWD / "site" / "index.html").exists():
    SITE_DIR = CWD / "site"
elif (CWD / "index.html").exists():
    SITE_DIR = CWD
else:
    SITE_DIR = CWD / "site"

ALERTS_JSON = SITE_DIR / "data" / "alerts.json"
NEWSLETTER_MD = SITE_DIR / "newsletter_draft.md"

SEC_USER_AGENT = os.environ.get("SEC_USER_AGENT", "RedFlagRadar/1.0 (contact@example.com)")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()

SEC_FEEDS = {
    "8-K": "https://www.sec.gov/cgi-bin/browse-edgar?action=getcurrent&type=8-K&company=&dateb=&owner=include&start=0&count=40&output=atom",
    "4": "https://www.sec.gov/cgi-bin/browse-edgar?action=getcurrent&type=4&company=&dateb=&owner=only&start=0&count=30&output=atom",
}

FORENSIC_PROMPT = """你是一位具備 9 年刑事偵查經驗與價值投資（巴菲特、蒙格、霍華·馬克斯）思維的「財報鑑識官」。
請閱讀以下 SEC 公開申報摘要，以嚴謹、白話、不浮誇的繁體中文輸出純 JSON（不要加 markdown 圍欄），欄位如下：
{
  "risk_level": "HIGH" 或 "MEDIUM" 或 "LOW",
  "category_label": "換會計師(8-K 4.01)" 或 "高管閃辭(8-K 5.02)" 或 "內部人異動(Form 4)" 或 "其他重大訊號",
  "headline": "25字以內的白話警示標題",
  "q1_departure_or_change": "刑警排雷第1問：屬於正常輪調/例行交易，還是異常跳船訊號？",
  "q2_pattern_clue": "刑警排雷第2問：從申報細節看，有哪些值得進一步追查的疑點或時間點巧合？",
  "q3_investor_action": "刑警排雷第3問：價值投資人應檢查財報哪兩項指標（如營業現金流、應收帳款、負債）來確認安全邊際？"
}
只依據提供資料判讀，不得捏造未出現的財報數字。
"""


def http_get(url: str, headers: dict, timeout: int = 20) -> str:
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="replace")


def discover_gemini_model() -> str:
    if not GEMINI_API_KEY:
        return ""
    try:
        url = f"https://generativelanguage.googleapis.com/v1beta/models?key={urllib.parse.quote(GEMINI_API_KEY)}"
        data = json.loads(http_get(url, {"Accept": "application/json"}, timeout=15))
        candidates = []
        for m in data.get("models", []):
            name = m.get("name", "").replace("models/", "")
            methods = m.get("supportedGenerationMethods", [])
            if "generateContent" in methods and "flash" in name.lower() and "tts" not in name.lower() and "image" not in name.lower():
                candidates.append(name)
        for pref in ("gemini-2.5-flash", "gemini-2.0-flash", "gemini-1.5-flash"):
            if pref in candidates:
                return pref
        return candidates[0] if candidates else ""
    except Exception as exc:
        print(f"[WARN] Could not list Gemini models: {exc}")
        return ""


def parse_sec_atom(xml_text: str, form_type: str) -> list[dict]:
    ns = {"atom": "http://www.w3.org/2005/Atom"}
    root = ET.fromstring(xml_text)
    items = []
    for entry in root.findall("atom:entry", ns):
        title = (entry.findtext("atom:title", default="", namespaces=ns) or "").strip()
        summary = (entry.findtext("atom:summary", default="", namespaces=ns) or "").strip()
        updated = (entry.findtext("atom:updated", default="", namespaces=ns) or "").strip()
        link_el = entry.find("atom:link", ns)
        link = link_el.attrib.get("href", "") if link_el is not None else ""
        entry_id = (entry.findtext("atom:id", default="", namespaces=ns) or link).strip()

        combined = f"{title} {summary}"
        if form_type == "8-K":
            is_401 = bool(re.search(r"\b4\.01\b", combined))
            is_402 = bool(re.search(r"\b4\.02\b", combined))
            is_502 = bool(re.search(r"\b5\.02\b", combined))
            if not (is_401 or is_402 or is_502):
                continue
            signal_tag = "8-K 4.01" if is_401 else ("8-K 4.02" if is_402 else "8-K 5.02")
        else:
            signal_tag = "Form 4"

        company_match = re.search(r"^(?:8-K|4)(?:/A)?\s*-\s*(.+?)\s*\((\d+)\)", title)
        company_name = company_match.group(1).strip() if company_match else title
        cik = company_match.group(2) if company_match else ""

        clean_summary = re.sub(r"<[^>]+>", " ", summary)
        clean_summary = re.sub(r"\s+", " ", clean_summary).strip()

        items.append(
            {
                "id": entry_id,
                "form_type": form_type,
                "signal_tag": signal_tag,
                "company": company_name,
                "cik": cik,
                "title": title,
                "summary": clean_summary[:1000],
                "updated": updated,
                "sec_url": link,
            }
        )
    return items


def rule_fallback(filing: dict) -> dict:
    if filing["signal_tag"] in ("8-K 4.01", "8-K 4.02"):
        risk, cat = "HIGH", "換會計師/財報重編(8-K)"
    elif filing["signal_tag"] == "8-K 5.02":
        risk, cat = "MEDIUM", "高管異動(8-K 5.02)"
    else:
        risk, cat = "LOW", "內部人申報(Form 4)"
    return {
        "risk_level": risk,
        "category_label": cat,
        "headline": f"{filing['company']} 觸發 {filing['signal_tag']} 異常申報",
        "q1_departure_or_change": "已由規則引擎自動標記；建議點擊 SEC 原文確認是否為非自願離職或更換查核會計師。",
        "q2_pattern_clue": f"申報摘要：{filing['summary'][:160]}",
        "q3_investor_action": "請比對近 4 季營業現金流與稅後淨利比值，並檢查應收帳款年增率是否異常高於營收。",
    }


def analyze_with_gemini(filing: dict, model_name: str) -> dict:
    if not GEMINI_API_KEY or not model_name:
        return rule_fallback(filing)
    try:
        endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{model_name}:generateContent?key={urllib.parse.quote(GEMINI_API_KEY)}"
        payload = {
            "contents": [
                {
                    "parts": [
                        {
                            "text": f"{FORENSIC_PROMPT}\n\n【SEC 申報資料】\n公司：{filing['company']}\n表單：{filing['signal_tag']}\n時間：{filing['updated']}\n摘要：{filing['summary']}"
                        }
                    ]
                }
            ],
            "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"},
        }
        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = json.loads(resp.read().decode("utf-8"))
            text = body["candidates"][0]["content"]["parts"][0]["text"]
            return json.loads(text)
    except Exception as exc:
        print(f"[WARN] Gemini fallback for {filing['company']}: {exc}")
        return rule_fallback(filing)


def load_existing_alerts() -> list[dict]:
    if not ALERTS_JSON.exists():
        return []
    try:
        return json.loads(ALERTS_JSON.read_text(encoding="utf-8")).get("alerts", [])
    except Exception:
        return []


def write_newsletter_draft(alerts: list[dict]) -> None:
    top_alerts = [a for a in alerts if not a.get("is_demo")][:5]
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [f"# 財報地雷雷達週報草稿 ({today})", ""]
    for idx, item in enumerate(top_alerts, 1):
        lines.extend(
            [
                f"## {idx}. [{item['risk_level']}] {item['company']} — {item['headline']}",
                f"- **訊號類型**：{item['category_label']}（`{item['signal_tag']}`）",
                f"- **排雷第 1 問**：{item['q1_departure_or_change']}",
                f"- **排雷第 2 問**：{item['q2_pattern_clue']}",
                f"- **排雷第 3 問**：{item['q3_investor_action']}",
                f"- **SEC 原始文件**：{item['sec_url']}",
                "",
            ]
        )
    NEWSLETTER_MD.parent.mkdir(parents=True, exist_ok=True)
    NEWSLETTER_MD.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    model_name = discover_gemini_model()
    print(f"[INFO] SITE_DIR={SITE_DIR}, Gemini model={model_name or 'rule-fallback'}")
    existing = load_existing_alerts()
    existing_ids = {a["id"] for a in existing if "id" in a}

    fetched = []
    for form_type, url in SEC_FEEDS.items():
        try:
            xml_text = http_get(url, {"User-Agent": SEC_USER_AGENT})
            parsed = parse_sec_atom(xml_text, form_type)
            fetched.extend(parsed[: (5 if form_type == "8-K" else 3)])
            time.sleep(0.3)
        except Exception as exc:
            print(f"[WARN] Failed fetching {form_type}: {exc}")

    new_records = []
    for filing in fetched:
        if filing["id"] in existing_ids:
            continue
        analysis = analyze_with_gemini(filing, model_name)
        new_records.append(
            {
                "id": filing["id"],
                "company": filing["company"],
                "cik": filing["cik"],
                "signal_tag": filing["signal_tag"],
                "updated": filing["updated"],
                "sec_url": filing["sec_url"],
                "is_demo": False,
                **analysis,
            }
        )
        time.sleep(0.4)

    real_existing = [a for a in existing if not a.get("is_demo")]
    merged = (new_records + real_existing)[:60] or existing

    ALERTS_JSON.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "last_updated_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "total_alerts": len(merged),
        "alerts": merged,
    }
    ALERTS_JSON.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    write_newsletter_draft(merged)
    print(f"[OK] Added {len(new_records)} new alerts. Total stored: {len(merged)}.")


if __name__ == "__main__":
    main()
