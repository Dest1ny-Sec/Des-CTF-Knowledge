---
title: "Terminal Challenge - Reverse Engineering"
contest: "business-ctf-2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn"
attack_chain: "dart → c2-mode w0w_y0u_f0und_m3 → **C2 Mode Activation**"
key_payload: "|"
one_liner: "Terminal Challenge - Reverse Engineering"
lesson: "|"
quality: "medium"
full_path: "business-ctf-2025-Terminal Challenge - Reverse Engineering.full.md"
meta_path: "business-ctf-2025-Terminal Challenge - Reverse Engineering.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Terminal Challenge - Reverse Engineering"
category: "pwn"
subcategory: "pwn"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 3
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/business-ctf-2025/blob/main/mobile/terminal/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（business-ctf-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: business-ctf-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Terminal Challenge - Reverse Engineering

# Terminal Challenge - Reverse Engineering

This challenge involves reverse engineering a terminal emulator that simulates a C2 (Command and Control) interface. The goal is to find the hidden flag by analyzing the application's code and functionality.

## Code Analysis

### Key Components

1. **C2 Mode Activation**
   - Located in `terminal_controller.dart`
   - Password is hardcoded: `c2Password = "w0w_y0u_f0und_m3"`
   - Activation check in `c2ModeCommand()` function

2. **Flag Encryption**
   - Located in `commands.dart`
   - Uses RC4 encryption (via PointyCastle library)
   - Base64 encoded secret: `3+3haP80SM7i/ijRRRlwt09zsPzc1o8tMQezph0Gm63nfkKl9GA=`
   - Encryption key is derived from the current path

3. **Decryption Process**
   ```dart
   Uint8List encryptedBytes = base64.decode(base64Secret);
   Uint8List keyBytes = Uint8List.fromList(utf8.encode(controller.currentPath));
   pc.StreamCipher cipher = pc.StreamCipher('RC4');
   cipher.init(false, pc.KeyParameter(keyBytes));
   Uint8List decryptedBytes = cipher.process(encryptedBytes);
   ```

## Solution Steps

1. **Code Analysis**
   - Examine `terminal_controller.dart` to find C2 mode password
   - Analyze `commands.dart` to understand flag encryption mechanism

2. **Exploitation**
   - Activate C2 mode using discovered password:
   ```
   c2-mode w0w_y0u_f0und_m3
   ```
   - Use `get-secret` command to trigger decryption:
   ```
   get-secret
   ```

## Technical Details

- **Encryption**: RC4 stream cipher
- **Key Derivation**: Current path is used as encryption key
- **Dependencies**:
  - `pointycastle: ^3.0.0` for RC4 implementation
  - `intl: ^0.19.0` for date formatting

## Available Commands

- `help` - Show available commands
- `ls [path]` - List directory contents
- `cd <directory>` - Change directory
- `echo <text>` - Display text
- `clear` - Clear the terminal screen
- `cat <file>` - Display file content
- `mkdir <directory>` - Create a new directory
- `touch <file>` - Create a new empty file
- `rm <file/dir>` - Remove a file or directory
- `date` - Show the curr`ent date and time
- `c2-mode <password>` - Activate C2 mode (requires password)
- `get-secret` - Display the secret message (C2 Mode only)
