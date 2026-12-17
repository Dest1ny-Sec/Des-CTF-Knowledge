---
title: "CTF Write-up: GPS Metadata Extraction"
contest: "swampCTF2025"
year: "2025"
difficulty: "medium"
vuln_type: "forensic_image"
attack_chain: "exiftool -GPS* IMG_4048.HEIC → GPS Position                    : 29 deg 39' 10.32\" N, 82 deg 19' 59.68\" W"
key_payload: "CTF{xx.xx.xx,xx.xx.xx}"
one_liner: "CTF Write-up: GPS Metadata Extraction"
lesson: "|"
quality: "medium"
full_path: "swampCTF2025-CTF Write-up_ GPS Metadata Extraction.full.md"
meta_path: "swampCTF2025-CTF Write-up_ GPS Metadata Extraction.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "CTF Write-up: GPS Metadata Extraction"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/MaaSecLab/CTF-Writeups/blob/main/swampCTF2025/OSINT/Party_Time!/README.md"
wp_author: "MaaSecLab"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（MaaSecLab-CTF-Writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: MaaSecLab-CTF-Writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# CTF Write-up: GPS Metadata Extraction


# CTF Write-up: GPS Metadata Extraction  

## Challenge Description  
> *This party house is known for its 3AM outings, but you've gotta work for the location if you want to come! Enter the GPS coordinates of the location!*  

### Flag Format  
The flag follows this format:  
- `swampCTF{xx.xx.xx,xx.xx.xx}`  
- `swampCTF{xx.xx, xx.xx}`  

### Provided File  
- `IMG_4048.HEIC`  

---

## Solution  

### 1. Understanding the File Format  
The provided image is in **HEIC format**, which is commonly used by iPhones. Unlike PNG or JPG, HEIC retains extensive metadata, including **GPS coordinates** if location services were enabled when the photo was taken.  

---

### 2. Extracting Metadata  
Since we were looking for **GPS coordinates**, we used `exiftool`, a powerful metadata extraction tool.  

#### **Command Used:**  
```bash
exiftool -GPS* IMG_4048.HEIC
```
  
This command specifically extracts **GPS-related metadata** from the image.  

#### **Extracted Data:**  
```
GPS Position                    : 29 deg 39' 10.32" N, 82 deg 19' 59.68" W
```

---

### 3. Formatting the Flag  
According to the challenge instructions, we formatted the coordinates into the required flag format:  

```plaintext
swampCTF{29.39.10,82.19.59}
```

---

## Tools Used  
- **`exiftool`** – Extracting metadata from the HEIC image  
- **HEIC File Analysis** – Understanding metadata storage in HEIC files  
- **Text Processing** – Formatting the extracted GPS coordinates  

 

---

🏆 **Flag:** `swampCTF{29.39.10,82.19.59}`  
