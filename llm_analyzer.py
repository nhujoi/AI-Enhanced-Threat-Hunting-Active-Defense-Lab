# source venv/bin/activate

import json
import time
import os
from datetime import datetime
import requests
import google.generativeai as genai

# 1. CẤU HÌNH API & WEBHOOK
DISCORD_WEBHOOK_URL = "discord_webhook_url"
API_KEY = "API_KEY_GENAI" 

genai.configure(api_key=API_KEY)
model = genai.GenerativeModel('gemini-3-flash-preview')

def send_discord_alert(log_feature, ai_result):
    """
    Gửi cảnh báo nhanh lên Discord Channel
    """
    if not DISCORD_WEBHOOK_URL.startswith("http"):
        print("[-] Bỏ qua Discord vì chưa cấu hình Webhook URL.")
        return

    agent_name = log_feature.get('agent_name', 'Unknown Host')
    event_id = log_feature.get('event_id', 'N/A')
    technique = ai_result.get('mitre_technique', 'N/A')
    confidence = ai_result.get('confidence_score', 0)
    reason = ai_result.get('reason', 'Không có thông tin.')

    embed_data = {
        "embeds": [{
            "title": "🚨 AI ENHANCED ALERT: PHÁT HIỆN MỐI ĐE DỌA 🚨",
            "color": 16711680, 
            "fields": [
                {"name": "🖥️ Máy bị nhiễm (Agent)", "value": f"`{agent_name}`", "inline": True},
                {"name": "⚙️ Sysmon Event ID", "value": f"`{event_id}`", "inline": True},
                {"name": "🎯 MITRE ATT&CK", "value": f"**{technique}**", "inline": False},
                {"name": "🤖 AI Confidence Score", "value": f"`{confidence}%`", "inline": True},
                {"name": "🧠 Tóm tắt phân tích", "value": f"_{reason}_", "inline": False}
            ],
            "footer": {"text": "Tự động phân tích bởi AI Threat Hunting Pipeline"}
        }]
    }

    try:
        response = requests.post(DISCORD_WEBHOOK_URL, json=embed_data)
        if response.status_code == 204:
            print("[+] Đã bắn cảnh báo thành công lên Discord SOC Channel!")
        else:
            print(f"[-] Lỗi gửi Discord: {response.status_code}")
    except Exception as e:
        print(f"[-] Không thể kết nối tới Discord: {e}")

def save_markdown_report(report_content, event_id):
    """
    Lưu báo cáo chi tiết ra file Markdown chuẩn DFIR
    """
    if not os.path.exists("DFIR_Reports"):
        os.makedirs("DFIR_Reports")
        
    # Tạo tên file có chứa thời gian thực để không bị trùng lặp
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    file_name = f"DFIR_Reports/Incident_Report_Ev{event_id}_{timestamp}.md"
    
    with open(file_name, "w", encoding="utf-8") as f:
        f.write(report_content)
        
    print(f"[+] Đã xuất báo cáo điều tra (DFIR Report) tại: {file_name}")

def analyze_with_llm(log_feature):
    """
    Gửi log lên LLM, yêu cầu trả về cả Tóm tắt (JSON) và Báo cáo chi tiết (Markdown)
    """
    event_id = log_feature.get('event_id', 'N/A')
    print(f"[*] Đang gửi log Sysmon Event ID {event_id} cho AI Engine (DFIR Mode)...")
    
    log_details_str = json.dumps(log_feature, indent=4, ensure_ascii=False)
    
    # PROMPT ĐƯỢC NÂNG CẤP DÀNH RIÊNG CHO DFIR
    prompt = f"""
    Bạn là một chuyên gia ứng cứu sự cố (Incident Responder) và DFIR cấp cao.
    Hãy phân tích sự kiện Sysmon sau đây. Nếu phát hiện đây là hành vi độc hại (ví dụ: OS Credential Dumping T1003.001), bạn phải lập một báo cáo điều tra.

    Dữ liệu sự kiện:
    {log_details_str}

    Nhiệm vụ: Trả về kết quả DUY NHẤT dưới định dạng JSON sau (KHÔNG in thêm bất kỳ văn bản nào ngoài khối JSON này). 
    Lưu ý: Trường "markdown_report" phải chứa nội dung văn bản được format bằng Markdown (dùng \\n để xuống dòng, dùng ## để làm tiêu đề).

    {{
        "is_malicious": true hoặc false,
        "confidence_score": <số nguyên từ 0 đến 100>,
        "mitre_technique": "<Mã MITRE, VD: T1003.001 hoặc N/A>",
        "reason": "<Giải thích ngắn gọn 1-2 câu lý do>",
        "markdown_report": "# BÁO CÁO ĐIỀU TRA SỰ CỐ (INCIDENT REPORT)\\n\\n## 1. Tóm tắt (Executive Summary)\\n<Mô tả chuyện gì đã xảy ra>\\n\\n## 2. Dấu hiệu thỏa hiệp (IOCs)\\n- **Tiến trình nguồn:** ...\\n- **Mục tiêu:** ...\\n\\n## 3. Phân tích Kỹ thuật (Technical Analysis)\\n<Phân tích sâu về CallTrace, GrantedAccess, mức độ nguy hiểm>\\n\\n## 4. Khuyến nghị Phản ứng (DFIR Recommendations)\\n<Đề xuất các bước tiếp theo như dùng Volatility dump RAM, cô lập mạng...>"
    }}
    """

    try:
        response = model.generate_content(prompt)
        result_text = response.text.strip()
        
        if result_text.startswith("```json"):
            result_text = result_text[7:-3].strip()
        elif result_text.startswith("```"):
            result_text = result_text[3:-3].strip()
            
        analysis_result = json.loads(result_text)
        return analysis_result

    except Exception as e:
        print(f"[-] Lỗi khi gọi API hoặc Parse JSON: {e}")
        return None

# ================= KỊCH BẢN CHẠY CHÍNH =================
if __name__ == "__main__":
    CLEAN_LOG_FILE = "filtered_dangerous_logs.json" 
    
    print("[*] Đang tải các log đáng ngờ đã được lọc...")
    try:
        with open(CLEAN_LOG_FILE, 'r', encoding='utf-8') as f:
            extracted_logs = json.load(f)
    except FileNotFoundError:
        print(f"[-] Không tìm thấy file {CLEAN_LOG_FILE}. Hãy chạy log_parser.py trước.")
        exit()
        
    print(f"\n[+] Tìm thấy {len(extracted_logs)} sự kiện. Bắt đầu luồng xử lý DFIR...\n")
    
    for idx, log in enumerate(extracted_logs):
        print(f"--- Đang xử lý sự kiện thứ {idx + 1} ---")
        
        result = analyze_with_llm(log)
        
        if result:
            print(f"-> Phán quyết: {'🚨 CÓ MÃ ĐỘC' if result.get('is_malicious') else '✅ AN TOÀN'} (Confidence: {result.get('confidence_score')}%)")
            
            # NẾU LÀ MÃ ĐỘC -> Discord alert + Markdown
            if result.get("is_malicious") == True:
                print(f"[*] Đang kích hoạt luồng cảnh báo và sinh báo cáo...")
                
                # 1. Bắn Discord
                send_discord_alert(log, result)
                
                # 2. Sinh file Markdown
                markdown_content = result.get("markdown_report", "")
                if markdown_content:
                    save_markdown_report(markdown_content, log.get("event_id"))
                else:
                    print("[-] AI không sinh được nội dung Markdown.")
                    
        print("-" * 50 + "\n")
        time.sleep(4)