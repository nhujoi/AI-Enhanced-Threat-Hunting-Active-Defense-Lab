import json
import os

# 1. TỪ ĐIỂN CẤU HÌNH: Khai báo Event ID và các trường cần rút trích
SYSMON_EXTRACT_CONFIG = {
    "1": ["Image", "CommandLine", "ParentImage", "ParentCommandLine", "User"], 
    "8": ["SourceImage", "TargetImage", "NewThreadId", "StartAddress"],        
    "10": ["SourceImage", "TargetImage", "GrantedAccess", "CallTrace"],        
    "11": ["Image", "TargetFilename", "CreationUtcTime"],                      
    "22": ["Image", "QueryName", "QueryStatus"]                                
}

def parse_wazuh_logs(log_file_path, target_event_ids=None, keyword_filter=None):
    extracted_features = []

    if not os.path.exists(log_file_path):
        print(f"[-] Không tìm thấy file log tại: {log_file_path}")
        return extracted_features

    print(f"[+] Đang phân tích file: {log_file_path} ...")
    
    with open(log_file_path, 'r', encoding='utf-8') as file:
        for line_num, line in enumerate(file, 1):
            try:
                log_entry = json.loads(line.strip())
                
                data = log_entry.get('data', {})
                win = data.get('win', {})
                system = win.get('system', {})
                eventdata = win.get('eventdata', {})
                
                provider_name = system.get('providerName')
                event_id = str(system.get('eventID'))
                
                if provider_name == 'Microsoft-Windows-Sysmon':
                    if target_event_ids and event_id not in target_event_ids:
                        continue
                        
                    if event_id in SYSMON_EXTRACT_CONFIG:
                        feature_dict = {
                            "timestamp": log_entry.get("timestamp", "N/A"),
                            "agent_name": log_entry.get("agent", {}).get("name", "N/A"),
                            "event_id": event_id
                        }
                        
                        fields_to_extract = SYSMON_EXTRACT_CONFIG[event_id]
                        has_keyword = False 
                        
                        # BẢN VÁ: Ép tất cả các key trong eventdata thành chữ thường để không sợ sai case
                        eventdata_lower_keys = {k.lower(): v for k, v in eventdata.items()}
                        
                        for field in fields_to_extract:
                            key_name = ''.join(['_'+c.lower() if c.isupper() else c for c in field]).lstrip('_')
                            
                            # Lấy value bằng cách gọi key dạng chữ thường
                            value = eventdata_lower_keys.get(field.lower(), "N/A")
                            feature_dict[key_name] = value
                            
                            if keyword_filter and keyword_filter.lower() in str(value).lower():
                                has_keyword = True
                                
                        if keyword_filter and not has_keyword:
                            continue
                            
                        extracted_features.append(feature_dict)
                        
            except json.JSONDecodeError:
                print(f"[-] Lỗi parse JSON ở dòng {line_num}")
                continue

    return extracted_features


if __name__ == "__main__":
    
    #log đầu vào
    REAL_LOG_FILE = "wazuh_archives_sample.json" 
    
    # Danh sách các Event ID được coi là "Nguy hiểm" hoặc đáng ngờ trong Sysmon
    DANGEROUS_EVENT_IDS = ["1", "8", "10", "22"]

    print(f"\n[*] Bắt đầu đọc file {REAL_LOG_FILE} và lọc các Event ID nguy hiểm: {DANGEROUS_EVENT_IDS}...")
    
    # Chạy hàm parser mà không dùng keyword_filter để lấy tất cả các log thuộc các Event ID trên
    results = parse_wazuh_logs(REAL_LOG_FILE, target_event_ids=DANGEROUS_EVENT_IDS)
    
    print(f"\n[!] Hoàn tất. Đã lọc ra được {len(results)} sự kiện có nguy cơ bảo mật cao.")
    
    # In ra 5 sự kiện đầu tiên để kiểm tra thay vì in toàn bộ
    print("\n--- Hiển thị 5 sự kiện đầu tiên ---")
    for i in range(min(5, len(results))):
        print(json.dumps(results[i], indent=4, ensure_ascii=False))
        
    # Lưu danh sách đã lọc ra một file JSON mới đẩy cho AI
    output_clean_file = "filtered_dangerous_logs.json"
    with open(output_clean_file, 'w', encoding='utf-8') as f:
        json.dump(results, f, indent=4, ensure_ascii=False)
        
    print(f"\n[+] Đã lưu toàn bộ {len(results)} sự kiện đã lọc vào file: {output_clean_file}")