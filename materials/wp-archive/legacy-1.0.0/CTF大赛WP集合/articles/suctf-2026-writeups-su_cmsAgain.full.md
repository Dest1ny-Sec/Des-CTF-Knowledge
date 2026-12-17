---
title: "su_cmsAgain"
contest: "suctf-2026-writeups"
year: "2026"
difficulty: "medium"
vuln_type: "crypto_hash"
tags:
  - "Web"
  - "Difficulty"
  - "Hard"
  - "Flag"
  - "SUCTF"
  - "y0ud1an_c00l_LiHua"
attack_chain: "php → Admin password: SUCTF@123!@#20260813 → Clear system cache (`Admin/Public/clearCache?Action=systemcache`) to recreate Temp dir with proper permissions (0755)"
key_payload: "CTF{y0ud1an_c00l_LiHua}"
one_liner: "su_cmsAgain"
lesson: "- `$_COOKIE` is often overlooked in input filtering — ThinkPHP's `think_filter` only covers GET/POST/REQUEST
- Commented-out security fixes are red flags (the CacheFile newline fix was explicitly disabled)
- CacheFile getshell requires both writing malicious data AND HTTP access to the cache file — directory permissions matter
- The `clearCache` → rebuild cycle is critical: deleting and recreating the Temp directory can break or restore web accessibility
- UNION-based extraction through numeric "
quality: "medium"
full_path: "suctf-2026-writeups-su_cmsAgain.full.md"
meta_path: "suctf-2026-writeups-su_cmsAgain.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "su_cmsAgain"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 4
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/hax1ng/suctf-2026-writeups/blob/main/web/su_cmsagain.md"
wp_author: "hax1ng"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（suctf-2026-writeups）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: suctf-2026-writeups"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# su_cmsAgain

# su_cmsAgain

**Category:** Web | **Difficulty:** Hard | **Flag:** `SUCTF{y0ud1an_c00l_LiHua}`

## TL;DR
YoudianCMS v9.5.21 with SQL injection via unsanitized cart cookie deserialization (`$_COOKIE` bypasses `think_filter`), chained with admin login (plaintext password extraction) and ThinkPHP 3.x CacheFile getshell (newline injection in cached data breaks out of PHP comment) for RCE.

## What We're Given
A YoudianCMS v9.5.21 instance with source code. The CMS runs on ThinkPHP 3.x (labeled "5.0" internally), Apache/2.4.29 (Ubuntu), PHP, and MySQL 5.x.

## Initial Recon
- Source code reveals DB credentials: `root/123456`, database `youdiancms`, table prefix `youdian_`
- Admin username `admin` confirmed via `showCode` endpoint
- Passwords stored in **plaintext**: `yd_password_hash()` returns input unchanged
- `think_filter` blocks ThinkPHP `EXP` array injection on `$_GET`, `$_POST`, `$_REQUEST` — but **NOT** `$_COOKIE`
- CacheFile.class.php line 201: the ThinkPHP cache getshell fix (`str_replace(PHP_EOL, '', $data)`) is **commented out**

## The Vulnerability Chain

### Step 1: SQL Injection via Cart Cookie

The `YdCart` class reads shopping cart data from cookie `youdiany_shopping_cart`, calls `unserialize(stripslashes(cookie_value))`, then uses the `ProductID` field directly in SQL:

```php
// YdCart::getTotalPrice() - line 316-320
foreach ($data as $v){
    $idlist .= $v['ProductID'].',';  // NO intval()!
}
$result = $m->where("InfoID in($idlist)")->getField('InfoID,InfoPrice');
```

Since `$_COOKIE` is NOT filtered by `think_filter` (only `$_GET`/`$_POST`/`$_REQUEST` are), we can inject arbitrary SQL. Cookie values must be URL-encoded (PHP auto-decodes them).

**UNION-based extraction via TotalPrice**: By injecting `0) UNION SELECT 1,ORD(MID((query),pos,1))-- -` as ProductID, the ASCII code of each character appears as `TotalPrice` in the JSON response — one request per character, no timing needed.

### Step 2: Admin Password Extraction

```
Admin password: SUCTF@123!@#20260813
```

Extracted via UNION-based blind SQLi from `youdian_admin` table.

### Step 3: Admin Login with OCR Captcha

Admin login requires MD5-hashed username and `yd_safe_encode`-encoded password. Captcha is required after failed attempts — solved via tesseract OCR.

### Step 4: CacheFile Getshell (ThinkPHP 3.x)

The `AttributeModel` uses `$this->cache(true, 0)->select()`, which writes query results to a PHP cache file in `./Data/runtime/Temp/` via `CacheFile::set()`:

```php
// CacheFile::set() - line 202
$data = "<?php\n//".sprintf('%012d',$expire).$check.$data."\n?>";
// The fix (str_replace newlines) is COMMENTED OUT at line 201!
```

The cache file format puts serialized data inside a `//` comment. If the data contains a **newline**, it breaks out of the comment, and anything after the newline executes as PHP.

**Injection**: Modified guestbook attribute `DisplayName` to contain `\n` + PHP code via `Admin/channelmodel/saveModifyField`:
```
,name\necho file_get_contents('/b2b27f1a12e1f4bcb3927024bdb92531.txt');//
```

**Trigger**:
1. Clear system cache (`Admin/Public/clearCache?Action=systemcache`) to recreate Temp dir with proper permissions (0755)
2. Submit guestbook via API to trigger `getAttribute(6)` → `cache(true)->select()` → writes cache file
3. Access `./Data/runtime/Temp/~@*.php` via HTTP → PHP code executes

### Step 5: Flag

The flag file was at `/b2b27f1a12e1f4bcb3927024bdb92531.txt` (world-readable, hidden filename). `/flag` existed but was root-only (permission denied).

## Key Takeaways
- `$_COOKIE` is often overlooked in input filtering — ThinkPHP's `think_filter` only covers GET/POST/REQUEST
- Commented-out security fixes are red flags (the CacheFile newline fix was explicitly disabled)
- CacheFile getshell requires both writing malicious data AND HTTP access to the cache file — directory permissions matter
- The `clearCache` → rebuild cycle is critical: deleting and recreating the Temp directory can break or restore web accessibility
- UNION-based extraction through numeric response fields (TotalPrice) is much faster than time-based blind SQLi
