---
title: "Writeup for: Hacker Typer"
contest: "TUCTF-2023"
year: "2023"
difficulty: "medium"
vuln_type: "misc"
attack_chain: "thon → text"
key_payload: "CTF{SuP3R_Typ3R}"
one_liner: "Writeup for: Hacker Typer"
lesson: "|"
quality: "medium"
full_path: "TUCTF-2023-Writeup for_ Hacker Typer.full.md"
meta_path: "TUCTF-2023-Writeup for_ Hacker Typer.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Writeup for: Hacker Typer"
category: "misc"
subcategory: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 2
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/V3innn/ctf-writeups/blob/main/TUCTF-2023/Programming_Hacker_Typer/README.md"
wp_author: "V3innn"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（V3innn-ctf）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: V3innn-ctf"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Writeup for: Hacker Typer

# Writeup for: Hacker Typer
This is a programming challenge
## Challenge Description: 
Only the most leet hackers can type faster than my bot. Can you beat it?
https://hacker-typer.tuctf.com

# Solve script

```python
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
import re
import time
from selenium.common.exceptions import WebDriverException

def solve_typing_challenge():
    driver = webdriver.Chrome() 

    try:
        driver.get("https://hacker-typer.tuctf.com")
        time.sleep(5) # just to give the browser time to open

        for _ in range(500): # because 0.1 speed is very fast and skips browser requests I change it to 0.5
            input_element = driver.find_element(By.NAME, "word")
            challenge_info = driver.find_element(By.NAME, "word-title").text
            word_to_type = challenge_info.split(":")[-1].strip()

            print("Word to type:", word_to_type)

            input_element.clear()
            input_element.send_keys(word_to_type)

            time.sleep(0.1) # the speed of the next comming word

            submit_button = driver.find_element(By.CSS_SELECTOR, "form button[type='submit']")
            submit_button.click()

            WebDriverWait(driver, 10).until(EC.presence_of_element_located((By.NAME, "status-title")))

            response = driver.find_element(By.NAME, "status-title").text
            print("Response received:", response)

            flag_match = re.search(r'TUCTF{.*?}', response)
            if flag_match:
                flag = flag_match.group()
                print("The flag:", flag)
                break

    except WebDriverException:
        print("WebDriverException error.")

    except Exception as e:
        print(f"Exception error: {e}")

    finally:
        print("")

solve_typing_challenge()
```

```text
flag:TUCTF{SuP3R_Typ3R}
```
