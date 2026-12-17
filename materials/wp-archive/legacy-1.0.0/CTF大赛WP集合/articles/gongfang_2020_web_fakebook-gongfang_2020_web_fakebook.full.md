---
title: "gongfang_2020_web_fakebook"
contest: "gongfang_2020_web_fakebook"
year: "2020"
difficulty: "medium"
vuln_type: "web_sqli"
attack_chain: "|"
key_payload: "flag{c1e552fdf77049fabf65168f22f7aeab}"
one_liner: "gongfang_2020_web_fakebook"
lesson: "|"
quality: "medium"
full_path: "gongfang_2020_web_fakebook-gongfang_2020_web_fakebook.full.md"
meta_path: "gongfang_2020_web_fakebook-gongfang_2020_web_fakebook.meta.md"
images_removed: true
images_removed_count: 11
schema_version: "v3.1.0-GitHub-Import"
summary: "gongfang_2020_web_fakebook"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 11
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DayDayDayDreaming/CTF-detailed-writeups/blob/main/web/gongfang_2020_web_fakebook/gongfang_2020_web_fakebook.md"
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

# gongfang_2020_web_fakebook



> 攻防世界 web高手进阶区 fakebook
>
> original writeup：https://blog.csdn.net/mochu7777777/article/details/104868401
>
> 待办事项：
>
> - [x] SSRF（服务器端请求伪造）漏洞
> - [x] waf检测
> - [x] 反序列化file文件协议
> - [x] /**/绕过方法

- 题目描述：

  ![image-20210129222607063](images/image-20210129222607063.png)

  注册一个facebook账号，用户名可以点击。

  

- 使用dirsearch工具扫描目录：

  ![image-20210129221836188](images/image-20210129221836188.png)

  扫描ip地址，发现存在robots.txt文件，进入查看：

  ![image-20210129221922225](images/image-20210129221922225.png)

- 代码审计

  下载user.php.bak文件，查看如下：

  <img src="images/image-20210129222017113.png" alt="image-20210129222017113" style="zoom:67%;" />

  分析代码，发现其对url参数没有进行任何的过滤，所以这里存在**ssrf**。

- 点击pengsj，出现下面的页面和url：

  ![image-20210129222347209](images/image-20210129222347209.png)

  `and 1=1` 页面正常：

  ![image-20210129222844545](images/image-20210129222844545.png)

  `and 1=2`页面异常：

  ![image-20210129222858274](images/image-20210129222858274.png)

  （上面的操作是判断是否存在**sql注入**的基本操作。）

  并且返回的页面中有报错信息，从报错信息中可以知道网站的绝对路径为`/var/www/html/`

- 开始注入过程（报错注入）

  使用`updatexml`报错注入查询信息：

  - **查询表名：**

    ` and updatexml(1,concat('~',(select table_name from information_schema.tables where table_schema=database())),1)`

    ![image-20210129224706977](images/image-20210129224706977.png)

    如图所示，数据库的表名为`users`。

  - **查询字段名：**

    `concat`每次只能显示一条信息，很不方便，使用`make_set`函数可以一次性把所有的获取的表名或者字段名显示出，构造payload：

    `and updatexml(1,make_set(3,'~',(select group_concat(column_name) from information_schema.columns where table_name='users')),1)` 

    ![image-20210129225340941](images/image-20210129225340941.png)

    字段名有no，username，passwd，data……

  - **查询数据data内容：**

    `and updatexml(1,make_set(3,'~',(select data from users)),1)`

    ![image-20210129225644517](images/image-20210129225644517.png)

- 反序列化构造file文件协议：

  通过以上信息，可以得出构造最后的payload的思路是：

  ***（注：这里访问的flag.php文件是在第一步目录扫描中得到的（别的writeup上说的，但是我并没有扫出来））***

  利用no参数进行注入，在**反序列化**中构造file文件协议，利用**服务端请求伪造漏洞**访问服务器上的`flag.php`文件，构造payload如下：***（这一步没有很明白，还需要再看资料学习一下）***

  `?no=0/**/union/**/select 1,2,3,'O:8:"UserInfo":3:{s:4:"name";s:1:"1";s:3:"age";i:1;s:4:"blog";s:29:"file:///var/www/html/flag.php";}' `

  因为这里有waf检测一些非法的字符，所以使用`/**/`的方法绕过。

  ![709817DD3F6FD841D54B4EA4C629AD50](images/709817DD3F6FD841D54B4EA4C629AD50.png)

  查看源代码：

  ![image-20210129230448054](images/image-20210129230448054.png)

  

- 所以最后的flag为：

  `flag{c1e552fdf77049fabf65168f22f7aeab}`

