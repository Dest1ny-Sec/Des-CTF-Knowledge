---
title: "gongfang_2020_web_bug"
contest: "gongfang_2020_web_bug"
year: "2020"
difficulty: "medium"
vuln_type: "web_upload"
attack_chain: "|"
key_payload: "|"
one_liner: "gongfang_2020_web_bug"
lesson: "|"
quality: "medium"
full_path: "gongfang_2020_web_bug-gongfang_2020_web_bug.full.md"
meta_path: "gongfang_2020_web_bug-gongfang_2020_web_bug.meta.md"
images_removed: true
images_removed_count: 12
schema_version: "v3.1.0-GitHub-Import"
summary: "gongfang_2020_web_bug"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 12
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/web/gongfang_2020_web_bug/gongfang_2020_web_bug.md"
wp_author: "DayDayDayDreaming"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（DayDayDayDreaming）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: DayDayDayDreaming"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# gongfang_2020_web_bug

### 一. 题目描述

进入一个网页，先注册再登陆，出现下面的页面：

![image-20210217111202229](images/image-20210217111202229.png)

对着页面一通乱点，点到manage页面提示说你不是个admin。

### 二. 分析

回到登陆界面，发现有个findpw的功能，找回密码，也就是会先验证你的身份，然后修改密码。我们可以通过这里的缺陷修改admin的密码，以获得admin权限查看manage页面的功能。

如下图所示，我们点击findpw，

![image-20210217111756662](images/image-20210217111756662.png)

验证身份后修改密码：

![image-20210217111833592](images/image-20210217111833592.png)



修改密码的时候使用burp抓包，如下图所示：

![image-20210217111854543](images/image-20210217111854543.png)

所以这个时候我们修改username=admin，将admin的密码修改为123:

![image-20210217112022372](images/image-20210217112022372.png)

退出后我们回到登陆界面，以admin的身份登陆，点击manage，弹出下面的错误：

![image-20210217112110090](images/image-20210217112110090.png)

这个时候我们回到burp中，抓包添加XFF=127.0.0.1:

![image-20210217112227284](images/image-20210217112227284.png)

查看返回包的内容，提示了一个url，module=filename，在这里想到文件上传，然后我们让do=upload，出现下面的界面：

![image-20210217112347264](images/image-20210217112347264.png)

提示我们上传一个image文件，这里应该是文件上传漏洞，我们需要上传一个php文件，随便写的一个php代码，以.jpg后缀命名后上传，提示下面的错误：

![image-20210217112453658](images/image-20210217112453658.png)

貌似不能直接用php代码，别的writeup说要这样写：

`<script language="php">a</script>`

写完之后要修改后缀为.jpg，上传，得到下面的信息：

![image-20210217112701009](images/image-20210217112701009.png)

走到这一步突然反应过来好像要先用burp抓包将.jpg后缀修改为.php才行：

![image-20210217112855643](images/image-20210217112855643.png)

返回的内容提示说他是一个php文件，我们将php改成php5就行了：

![image-20210217112947515](images/image-20210217112947515.png)

最后找到了我们要的flag。