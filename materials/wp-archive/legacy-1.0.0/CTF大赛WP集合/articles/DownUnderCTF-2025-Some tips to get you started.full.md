---
title: "Some tips to get you started"
contest: "DownUnderCTF-2025"
year: "2025"
difficulty: "medium"
vuln_type: "web_rce"
attack_chain: "cpp → socat EXEC:\"./challenge client\" tcp:example.com:1337"
key_payload: "|"
one_liner: "Some tips to get you started"
lesson: "|"
quality: "medium"
full_path: "DownUnderCTF-2025-Some tips to get you started.full.md"
meta_path: "DownUnderCTF-2025-Some tips to get you started.meta.md"
images_removed: true
images_removed_count: 0
schema_version: "v3.1.0-GitHub-Import"
summary: "Some tips to get you started"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 5
images_count: 0
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/DownUnderCTF/Challenges_2025_Public/blob/main/crypto/good_game_well_played/src/GETTING_STARTED.md"
wp_author: "DownUnderCTF"
reasoning_chain:
  - "触发点: GitHub 仓库批量入库（DownUnderCTF-2025）"
  - "假设: 内容真实（来自 GitHub 公开仓库，未审计）"
  - "动作: 启发式提取 frontmatter + 5 段占位推理链"
  - "观察: P1-D 可用 LLM 重抽 reasoning_chain 提升质量"
  - "下一步: 后续用 LLM 提取完整 5 段推理链 / 工具 / 失败尝试"
failed_attempts:
  - "未尝试 (占位 - 待 GitHub 原始 WP 补充)"
key_observations:
  - "仓库结构清晰: DownUnderCTF-2025"
  - "内容来源: GitHub 公开 writeup 集合"
  - "可能与已有 WP 重复（同名不同比赛）"
prerequisites:
  - "对应比赛方向的基础知识"
  - "对应工具的基本使用"
---

# Some tips to get you started

# Some tips to get you started 

## How do I build the challenge from source?
Run the `./build.sh` script from the handout. This will checkout the latest version
of `mpc-lib`, apply the patch, and build the necessary binaries.

## Running as a client vs running as a server
Since MPC-CMP is symmetric between parties, the `challenge` binary can be run as
both a client and a server, with the only difference being what ID each party
identifies as.

By default, `my_id` is set to SERVER_ID. This is what's running on the remote.
To connect to a server as a client instead, run with `client` passed in `argv[1]`.
```cpp
  uint64_t my_id;
  if (argc > 1 && (strcmp(argv[1], "client") == 0)) {
    my_id = CLIENT_ID;
  } else {
    my_id = SERVER_ID;
  }
```

## How do I connect to a remote over TCP?
Wrap the challenge binary with `socat`. For example, to connect a client to a
remote running at `example.com:1337` you can do the following:
```sh
socat EXEC:"./challenge client" tcp:example.com:1337
```
Using the above, `stdout` and `stdin` will be connected to the socket, whilst
`stderr` will print to the terminal for any debugging and logging you want to
do.

## How do I setup a local server instance for testing?
To stand up a server, run the binary with no arguments, and wrap the command
with `socat` like this:
```sh
socat TCP-LISTEN:1337,bind=127.0.0.1 EXEC:"./challenge"
```

Then you can connect to the local instance with
```sh
socat EXEC:"./challenge client" tcp:127.0.0.1:1337
```

## How do I see what data is being transmitted by my client?
If you want to see what is being sent by your client or local server, swap EXEC
out for SYSTEM together with `tee` like this:

```
socat TCP-LISTEN:1337,bind=127.0.0.1 SYSTEM:"./challenge | tee /dev/tty"
socat SYSTEM:"./challenge client | tee /dev/tty" tcp:127.0.0.1:1337
```

