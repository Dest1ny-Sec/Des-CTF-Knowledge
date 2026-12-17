---
title: "**Write-up — deep_filter (Steganography / PNG Internals)**"
contest: "hackday-2026"
year: "2026"
difficulty: "medium"
vuln_type: "forensic_stego"
attack_chain: "[ filter_byte | pixel_data... ] → 1 → 0 → Parse the PNG and collect each `IDAT` chunk."
key_payload: "|"
one_liner: "**Write-up — deep_filter (Steganography / PNG Internals)**"
lesson: "|"
quality: "medium"
full_path: "hackday-2026-_Write-up — deep_filter (Steganography _ PNG Internals).full.md"
meta_path: "hackday-2026-_Write-up — deep_filter (Steganography _ PNG Internals).meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "**Write-up — deep_filter (Steganography / PNG Internals)**"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/PantaRhei/Write-up-hackday-2026/blob/main/Steganography/deep_filter.md"
wp_author: "PantaRhei"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（hackday-2026）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: hackday-2026"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# **Write-up — deep_filter (Steganography / PNG Internals)**


# **Write-up — deep_filter (Steganography / PNG Internals)**

**Challenge context:**
A former *Tecktonik Krew* member, who also acted as a low-level data courier for a shadow organization, has disappeared. His last known upload is a strangely compressed PNG file.


# **1. Preliminary Analysis**

Initial reconnaissance uses standard steganography and forensics tools:

* `strings` → no meaningful plaintext
* `exiftool` → standard PNG metadata
* `binwalk` → detects only the PNG container, no embedded files
* `zsteg` and `zsteg -a` → no output beyond some uniform characters (“RRRQQQ@@@”)
* No appended payload, no alternate chunks, no palette anomalies, no LSB irregularities

All standard hiding methods fail.
This indicates that **the embedded data is not located inside the pixel values**, and not appended or nested.

At this point, the PNG file format itself becomes the primary object of investigation.

# **2. PNG Internals: The Key Insight**

A PNG image contains one or more `IDAT` chunks storing compressed pixel data.
Once the `IDAT` stream is decompressed, each scanline follows this structure:

```
[ filter_byte | pixel_data... ]
```

The **filter byte** (0 to 4) is used by the PNG reconstruction algorithm to optimize compression. In most legitimate images, filter values vary across scanlines based on pixel patterns.

In this file, however, an anomaly appears:

* All filter bytes are either **1** or **2**
* Their distribution is highly structured, not natural

This strongly suggests intentional encoding.

# **3. Hypothesis: Data Encoded in Filter Bytes**

Given that:

* The filter byte appears once per image row
* The PNG has a height of **275** rows
* Each filter byte is limited to {1, 2}

A mapping can be defined:

```
1 → 0
2 → 1
```

This yields a binary stream of 275 bits.
Grouping by 8 bits yields 34 bytes of potential ASCII data.


# **4. Technical Extraction Procedure**

Steps:

1. Parse the PNG and collect each `IDAT` chunk.
2. Concatenate and decompress the chunks using zlib.
3. Given:
   * Width = 250 pixels
   * Height = 275 scanlines
   * RGB = 3 bytes per pixel
   * Scanline length = 1 filter byte + 250×3 = 751 bytes
4. Extract the first byte of each scanline (the filter byte).
5. Convert filter values:
   * `1 → 0`
   * `2 → 1`
6. Parse the resulting bitstream into bytes.
7. Decode as ASCII.


# **5. Extraction Script**

```python
import struct, zlib

png_path = "logo.png"

data = open(png_path, "rb").read()
assert data[:8] == b"\x89PNG\r\n\x1a\n"

pos = 8
idat = b""
while pos < len(data):
    length = struct.unpack(">I", data[pos:pos+4])[0]; pos += 4
    ctype  = data[pos:pos+4]; pos += 4
    chunk  = data[pos:pos+length]; pos += length
    pos += 4  # crc
    if ctype == b"IDAT":
        idat += chunk

raw = zlib.decompress(idat)

width, height = 250, 275
rowlen = 1 + width * 3  # filter + RGB data

filters = [raw[i*rowlen] for i in range(height)]
bits = [(1 if f == 2 else 0) for f in filters]

out = bytearray()
for i in range(0, len(bits)//8 * 8, 8):
    byte = 0
    for b in bits[i:i+8]:
        byte = (byte << 1) | b
    out.append(byte)

print(out.decode(errors="ignore"))
```

The decoded output is:

```
HACKDAY{S0_MuCh_D4T4_!N_PnG}
```


# **6. Why Standard Tools Fail**

### **zsteg**

Specializes in LSB steganography on pixel data and palette manipulation.
The embedded content is not in the pixel data but in **structure-level metadata** that exists *before* the pixels.

### **binwalk**

Designed to detect embedded files or appended data using magic signatures.
The PNG is structurally valid and contains no appended payload.

### **strings/exiftool**

No plaintext in file structure or metadata.

The challenge circumvents classical steganography by modifying a low-level field that is:

* valid
* preserved through compression
* required by the PNG standard
* ignored by most steganalysis tools

This makes the technique both subtle and resilient.


# **7. Conclusion**

The challenge’s key concept was recognizing that the PNG filter bytes—normally used internally by the PNG reconstruction algorithm—can be repurposed as a covert information channel. By encoding binary information in these filter bytes, the author ensured that:

* the image remained fully valid
* conventional steganography tools would fail
* the only solution was a deeper understanding of PNG internals

The embedded message successfully decodes to the flag.

# **Final Flag**

```
HACKDAY{S0_MuCh_D4T4_!N_PnG}
```


