#!/usr/bin/env python3
"""
RedFlagRadar (財報地雷雷達) - SEC EDGAR Automated Filing Scanner
Zero external dependencies (Python 3.9+ stdlib only).
Scans SEC EDGAR latest 8-K (Item 4.01 Auditor Change / Item 5.02 Officer Departure)
and Form 4 (Insider Selling) filings, optionally analyzes them with Gemini API
using the 3-Question Forensic Detective Framework, and updates site/data/alerts.json
plus a weekly newsletter draft.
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

ROOT_DIR = Path(__file__).resolve().parent.parent
ALERTS_JSON = ROOT_DIR / "site" / "data" / "alerts.json"
NEWSLETTER_MD = ROOT_DIR / "site" / "newsletter_draft.md"

# SEC EDGAR requires a descriptive User-Agent header: "AppName ContactEmail"
SEC_USER_AGENT = os.environ.get("SEC_USER_AGENT", "RedFlagRadar/1.0 (your_email@example.com)")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "").strip()
GEMINI_MODEL = os.environ.get("GEMINI_MODEL", "gemini-2.5-flash")

SEC_FEEDS = {
    "8-K": "https://www.sec.gov/cgi-bin/browse-edgar?action=getcurrent&type=8-K&company=&dateb=&owner=include&start=0&count=40&output=atom",
    "4": "https://www.sec.gov/cgi-bin/browse-edgar?action=getcurrent&type=4&company=&dateb=&owner=only&start=0&count=30&output=atom",
}

FORENSIC_PROMPT = """你是一位具備 9 年刑事偵查經驗與價值投資（巴菲特、蒙格、霍華·馬克斯）思維的「財報鑑識官」。
請閱讀以下 SEC 公開申報摘要，以嚴謹、白話、不浮誇的繁體中文輸出 JSON（不要加 markdown 圍欄），欄位如下：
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

        # Filter 8-K strictly for high-signal items (4.01 auditor change, 5.02 officer departure, 4.02 non-reliance)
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

        company_match = re.search(r"-\s*(.+?)\s*\((\d+)\)", title)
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


def analyze_with_gemini(filing: dict) -> dict:
    if not GEMINI_API_KEY:
        # Rule-based fallback when API key is not configured yet
        if filing["signal_tag"] in ("8-K 4.01", "8-K 4.02"):
            risk = "HIGH"
            cat = "換會計師/財報重編(8-K)"
        elif filing["signal_tag"] == "8-K 5.02":
            risk = "MEDIUM"
            cat = "高管異動(8-K 5.02)"
        else:
            risk = "LOW"
            cat = "內部人申報(Form 4)"
        return {
            "risk_level": risk,
            "category_label": cat,
            "headline": f"{filing['company']} 觸發 {filing['signal_tag']} 異常申報",
            "q1_departure_or_change": "尚未設定 GEMINI_API_KEY，目前以規則引擎標記；建議點擊 SEC 原文確認是否為非自願離職或更換查核會計師。",
            "q2_pattern_clue": f"申報摘要：{filing['summary'][:160]}",
            "q3_investor_action": "請比對近 4 季營業現金流與稅後淨利比值，並檢查應收帳款年增率是否異常高於營收。",
        }

    endpoint = f"https://generativelanguage.googleapis.com/v1beta/models/{GEMINI_MODEL}:generateContent?key={urllib.parse.quote(GEMINI_API_KEY)}"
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
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=30) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        text = body["candidates"][0]["content"]["parts"][0]["text"]
        return json.loads(text)


def load_existing_alerts() -> list[dict]:
    if not ALERTS_JSON.exists():
        return []
    try:
        data = json.loads(ALERTS_JSON.read_text(encoding="utf-8"))
        return data.get("alerts", [])
    except Exception:
        return []


def write_newsletter_draft(alerts: list[dict]) -> None:
    top_alerts = [a for a in alerts if not a.get("is_demo")][:5]
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    lines = [
        f"# 財報地雷雷達週報草稿 ({today})",
        "",
        "本週 SEC EDGAR 自動掃描重點（請花 5 分鐘覆核後貼至 Beehiiv / Substack 發送）：",
        "",
    ]
    if not top_alerts:
        lines.append("本週尚無即時抓取紀錄，請先確認 GitHub Actions 排程已執行。")
    else:
        for idx, item in enumerate(top_alerts, 1):
            lines.extend(
                [
                    f"## {idx}. [{item['risk_level']}] {item['company']} — {item['headline']}",
                    f"- **訊號類型**：{item['category_label']}（`{item['signal_tag']}`）",
                    f"- **排雷第 1 問（異常度）**：{item['q1_departure_or_change']}",
                    f"- **排雷第 2 問（疑點線索）**：{item['q2_pattern_clue']}",
                    f"- **排雷第 3 問（財報檢核）**：{item['q3_investor_action']}",
                    f"- **SEC 原始文件**：{item['sec_url']}",
                    "",
                ]
            )
    NEWSLETTER_MD.write_text("\n".join(lines), encoding="utf-8")


def main() -> None:
    headers = {"User-Agent": SEC_USER_AGENT, "Accept-Encoding": "gzip, deflate"}
    existing = load_existing_alerts()
    existing_ids = {a["id"] for a in existing if "id" in a}

    fetched = []
    for form_type, url in SEC_FEEDS.items():
        try:
            xml_text = http_get(url, {"User-Agent": SEC_USER_AGENT})
            parsed = parse_sec_atom(xml_text, form_type)
            # Limit per run to stay well within free API quotas
            limit = 5 if form_type == "8-K" else 3
            fetched.extend(parsed[:limit])
            time.sleep(0.3)  # Respect SEC rate limit (max 10 req/sec)
        except Exception as exc:
            print(f"[WARN] Failed fetching {form_type}: {exc}")

    new_records = []
    for filing in fetched:
        if filing["id"] in existing_ids:
            continue
        try:
            analysis = analyze_with_gemini(filing)
        except Exception as exc:
            print(f"[WARN] Gemini analysis failed for {filing['company']}: {exc}")
            continue

        record = {
            "id": filing["id"],
            "company": filing["company"],
            "cik": filing["cik"],
            "signal_tag": filing["signal_tag"],
            "updated": filing["updated"],
            "sec_url": filing["sec_url"],
            "is_demo": False,
            **analysis,
        }
        new_records.append(record)
        time.sleep(0.5)

    # Keep live alerts first; remove demo records once real alerts exist
    real_existing = [a for a in existing if not a.get("is_demo")]
    merged = (new_records + real_existing)[:60]
    if not merged:
        merged = existing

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
