---
title: "Synopsis"
contest: "business-ctf-2024"
year: "2024"
difficulty: "medium"
vuln_type: "pwn_rop"
attack_chain: "|"
key_payload: "|"
one_liner: "Synopsis"
lesson: "|"
quality: "medium"
full_path: "business-ctf-2024-Synopsis.full.md"
meta_path: "business-ctf-2024-Synopsis.meta.md"
images_removed: true
images_removed_count: 5
schema_version: "v3.1.0-GitHub-Import"
summary: "Synopsis"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 5
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hackthebox/business-ctf-2024/blob/main/ics/Shush Protocol [Very Easy]/README.md"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（business-ctf-2024）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: business-ctf-2024"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Synopsis

![img](assets/banner.png)

<img src='assets/htb.png' style='margin-left: 20px; zoom: 80%;' align=left /> <font size='10'>Shush Protocol</font>

20<sup>th</sup> May 2024

Prepared By: diogt

Challenge Author(s): diogt

Difficulty: <font color=green>Very Easy</font>

Classification: Official

# Synopsis

- Analyze Modbus/TCP network traffic of custom Function Code

## Description

- The crew sets their sights on an abandoned fertilizer plant, a desolate structure rumored to hold a cache of ammonium nitrate—crucial for their makeshift explosives. Navigating through the plant’s crumbling corridors, they reach the main control room where a dusty, outdated PLC still hums faintly with power. The crew's hackers spring into action, connecting their equipment to the network of the PLC and starting the process of extracting data. They know that finding the password the control device uses to connect to the PLC is key to gaining full access to it. The hackers deploy network enumeration tools to scan for active devices on the plant's internal network. They meticulously sift through IP addresses, looking for clues that might reveal the password. After several tense hours, they pinpoint the device—a ruggedized industrial computer buried under layers of dust, still linked to the PLC that performs certain diagnostic operations under a custom protocol on a specific interval. Having captured the traffic from that connection the only thing that remains is to locate the packet that contains the secret information.

## Skills Required

- Basic use of Wireshark

## Skills Learned

- Examine Modbus/TCP packets

# Enumeration

## Analyzing the files

The challenge provides us with only one downloadable PCAP file. Upon opening the file using Wireshark it appears that it contains network traffic from a Modbus network.

![wireshark_1](assets/wireshark_1.png)

The objective is to identify the password written using a custom protocol. By inspecting the Modbus/TCP packets, we can see several packets with an unknown function (102). This could indicate a proprietary protocol that uses a function code not recognized by the standard Modbus protocol configuration. We can follow the tcp stream of these packets to observe the full transmission of data.

![tcp_stream](assets/tcp_stream.png)

And to make the view more clear change the display of the data to Hex Dump. Finally we can observe the flag bytes in the place of the bytes written into the registers.

![raw](assets/raw.png)

# Solution: 

## Getting the Flag

Only one packet appears to contain a lot of data. Changing the view format to ASCII reveals the user (operator) and password (flag)

![flag](assets/flag.png)
