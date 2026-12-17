---
title: "🎧 CTF Speaker — Write-Up"
contest: "NNS CTF 2025"
year: "2025"
difficulty: "medium"
vuln_type: "pwn_rop"
tags:
  - "Misc"
attack_chain: "Loaded the exported [`ctf-speaker-full-audio.mp3`](ctf-speaker-full-audio.mp3) into **Ableton Live 12 Suite**. → Trimmed the clip down to only the suspicious beeps. → Verified that the tones were indeed structured enough to be Morse code."
key_payload: "|"
one_liner: "🎧 CTF Speaker — Write-Up"
lesson: "|"
quality: "medium"
full_path: "NNS CTF 2025-🎧 CTF Speaker — Write-Up.full.md"
meta_path: "NNS CTF 2025-🎧 CTF Speaker — Write-Up.meta.md"
images_removed: true
images_removed_count: 11
schema_version: "v3.1.0-GitHub-Import"
summary: "🎧 CTF Speaker — Write-Up"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 11
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/t4mpr/ctf-writeups/blob/main/ctf-speaker-writeup/README.md"
wp_author: "t4mpr"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（t4mpr-ctf-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: t4mpr-ctf-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# 🎧 CTF Speaker — Write-Up

#  🎧 CTF Speaker — Write-Up


NNS CTF 2025

**Category:** Misc  
**Points:** 454   
**Flag Format:** `NNS{...}`  

---

## 📜 Challenge 

![NNS CTF SPEAKER PRE-SOLVE](images/ctf-speaker-pre-solve.png)


> "I heard some strange sounds at the last CTF I attended, so I got out my analyser. You may need the analyser software from:  
> [Ellisys Better Analysis Tool](https://www.ellisys.com/better_analysis/bta_latest.htm)"

File provided: [`ctf-speaker.btt`](files/ctf-speaker.btt)

---

## 🔍 Step 1 — Inspecting the Capture

After extracting the archive, I found a `.btt` file. This format is a proprietary Bluetooth trace used by **Ellisys Bluetooth Analyzer**.

I opened the file in the [Ellisys Better Analysis](https://www.ellisys.com/better_analysis/bta_latest.htm) software and started examining the captured packets.

- Filtering the trace showed **AVDTP Media Packets**, which which corresponds to Bluetooth audio streaming.  
- The software’s **Audio playback feature** let me listen to the captured stream.  

![Ellisys Bluetooth Analyzer](images/Ellys_Bluetooth_Analyzer-1.png)



---

## 🎶 Step 2 — Finding Suspicious Audio

Listening through the playback, I noticed that around the **65s–100s** mark there were **beeps** that didn’t sound like regular audio. These resembled **Morse code tones**.

Rather than trying to figure out how to export ONLY this segment of the audio in this software (that I had never used before), I just exported the entire audio capture file. 

Full audio capture file: [`ctf-speaker-full-audio.mp3`](ctf-speaker-full-audio.mp3)




---

## 🎛 Step 3 — Audio Processing

To isolate the Morse code section more clearly:

1. Loaded the exported [`ctf-speaker-full-audio.mp3`](ctf-speaker-full-audio.mp3) into **Ableton Live 12 Suite**.  
2. Trimmed the clip down to only the suspicious beeps.  
3. Verified that the tones were indeed structured enough to be Morse code.  
4. EQ'd the audio so the beeps were more dominant in the audio file

![Ableton Audio Clip](images/ableton-1.png)
5. Extracted 65s-100s from original audio export to a smaller, more digestable version

[`ctf-speaker-clip.mp3`](files/ctf-speaker-clip.mp3)

---

## 🔑 Step 4 — Decoding the Morse

I uploaded the clipped audio to [morsecode.world’s adaptive decoder](https://morsecode.world/international/decoder/audio-decoder-adaptive.html).

![Morse Code World](images/morsecode.world.png)


- At first, the live text decoder produced **gibberish** (random letters).  
![Morse Code Gibberish](images/morse-code-gibberish.png)
- However, scrolling further down, the **spectrogram output** actually **drew letters visually**.
![Morse Code Clear](images/morse-code-1.png)


- Ther's the flag!  Watching carefully while the audio played, it spelled out the flag in the correct flag format `NNS{...}`  

![Flag Part 1](images/flag-pt-1.png)  
![Flag Part 2](images/flag-pt-2.png)  
![Flag Part 3](images/flag-pt-3.png)  
![Flag Part 4](images/flag-pt-4.png)   

---

## 🏁 Step 5 — Submit The Flag!

We got it!  After typing the flag into a text editor from watching it draw out while listening to the audio on [morsecode.world’s adaptive decoder](https://morsecode.world/international/decoder/audio-decoder-adaptive.html), I went ahead and submitted the flag.


![NNS CTF SPEAKER](images/nns-ctf-speaker.png)

That's it!  
`{5n1ff1ng_HCI_tO_pl4y_sOund}`

I had a great time solving this challenge.  Special thanks to my teammates at [Lil L3AK](https://ctftime.org/team/373171/) and [NNS CTF](https://nnsc.tf/) team for putting together some great challenges and overall, a fun and challenging CTF!

See you next year!

-[t4mpr](https://linkedin.com/in/smosillo)




