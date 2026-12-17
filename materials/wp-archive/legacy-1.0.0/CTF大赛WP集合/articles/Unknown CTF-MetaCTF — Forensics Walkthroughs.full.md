---
title: "MetaCTF — Forensics Walkthroughs"
contest: "Unknown CTF"
year: "2025"
difficulty: "medium"
vuln_type: "forensic_pcap"
attack_chain: "|"
key_payload: "|"
one_liner: "MetaCTF — Forensics Walkthroughs"
lesson: "|"
quality: "medium"
full_path: "Unknown CTF-MetaCTF — Forensics Walkthroughs.full.md"
meta_path: "Unknown CTF-MetaCTF — Forensics Walkthroughs.meta.md"
images_removed: true
images_removed_count: 48
schema_version: "v3.1.0-GitHub-Import"
summary: "MetaCTF — Forensics Walkthroughs"
category: "misc"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 48
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/t4mpr/ctf-writeups/blob/main/MetaCTF-Walkthroughs/README.md"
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

# MetaCTF — Forensics Walkthroughs

# MetaCTF — Forensics Walkthroughs



## I've Got The Magic


![Magic In Me ](images/Magic_In_Me.png)

File provided: [`magicinme`](files/magicinme)

by typing `file magicinme` into our termianl - we discover the file type without the file having the correct extention. (i.e .7z or .zip)

We then change add the correct extention to the file `mv magicinme magicinme.7z`

 ![Magic In Me 1](images/Magic_In_Me_1.png)

Then, we unzip with `7z e magicinme.7z`

![Magic In Me 2](images/Magic_In_Me_2.png)

open the file with `xdg-open flag.jpg`

![Magic In Me 3](images/Magic_In_Me_3.png)

Retrieve the flag

![magic_in_me_flag](images/flag.jpg)



## Forensics, Here I Come

![Here I Come](images/Here_I_come_.png)

`xxd -l 2 [filename]`

Breakdown of the command:
- xxd: Creates a hex dump of a file.
- -l 2: Limits the output to the first 2 bytes.
- [filename]: The file you want to examine.

Example output for a Windows executable:
![Here I Come 1](images/Here_I_come_1.png)



## Can PowerShell Please Join Us On the Stage?

![Can Powershell Plz](images/Can_Powershell_Plz.png)

To solve this we take the base64 encoded blob and throw it in to [Cyberchef](https://gchq.github.io/CyberChef/) selecting `From Base64` and dragging it into the `Recipe` Section

![Can Powershell Plz](images/Can_Powershell_Plz_1.png)




## On The Wire

![On The Wire](images/On_The_Wire.png)

Opening the provided [.pcap file](files/creds.pcap) in Wireshark shows plaintext unencrypted credentials  

![On The Wire 2](images/On_The_Wire_2.png)



## Anonymoose

![Anonymoose](images/Anonymoose.png)

Using exiftool we are able to view the metadata in the [provided .pdf](files/D34DM0053_Open_Letter_Mental_Health.pdf)

![Anonymoose](images/Anonymoose_1.png)


## runCAPTCHA

![runCAPTCHA](images/runCAPTCHA.png)

Visiting the provided [URL](https://metaproblems.com/3bd33118c7a7faa98c23c76ea8aa782e/) - Right click > Inspect brings up Google Chrome's Developer Tools

We find a function that looks suspicious
![runCAPTCHA](images/runCAPTCHA_2.png)

From here we take this Base64 blob and bring it in to [Cyberchef](https://gchq.github.io/CyberChef/#recipe=From_Base64('A-Za-z0-9%2B/%3D',true,false)Decode_text('UTF-16LE%20(1200)')&input=YlFCekFHZ0FkQUJoQUNBQWFBQjBBSFFBY0FBNkFDOEFMd0J1QUc4QWJnQnRBR0VBYkFCcEFHTUFhUUJ2QUhVQWN3QmpBR0VBY0FCMEFHTUFhQUJoQUM0QWJRQmxBSFFBWVFCd0FISUFid0JpQUd3QVpRQnRBSE1BTGdCakFHOEFiUUF2QUUwQVpRQjBBR0VBUXdCVUFFWUFld0JHQURRQWF3QXpBRjhBWXdBMEFIQUFWQUJqQUdnQVFBQnpBRjhBY2dCMUFFNEFYd0J0QURRQWJBQjNBRFFBY2dBekFIMEE&oenc=65001) Using the `From Base64` and `Becode Text UTF-16LE (1200)` given that this looks to be Base64 encoded and we see this `powershell.exe -eC` 

In PowerShell, the flag -eC (or -EncodedCommand) tells PowerShell to expect the following argument as a Base64-encoded string that represents the script/command to run.

> "Becode Text UTF-16LE (1200)" refers to the process of decoding or interpreting text that has been encoded using the UTF-16 Little Endian (LE) character encoding, specifically using code page ID 1200, which is commonly associated with UTF-16LE in Microsoft environments like .NET and PowerShell."

From here we find the malicious URL and our flag

![runCAPTCHA](images/runCAPTCHA_3.png)



## Browser, Wowser
![browser](images/Browser_Wowser.png)

Knowing what we are looking for  `"MetaCTF"`  If we wanted to find the flag with  minimal effort we could just run
`strings places.sqlite | grep MetaCTF{`

![browser](images/Browser_Wowser_2.png)

## Spam to Ham
![spam](images/spam_to_ham_chal.png)

This challenge gives us an [email](files/spam_not_ham.txt) that was intercepted that has some base64 encoded contents. If we inspect the file we see that the message contains a clue `I've attached an image in this email` 
![spam](images/spam_to_ham_email.png) 

Taking the very large base64 encoded blob and putting it into Cyberchef gives us a hint.

![spam](images/spam_to_ham_cyberchef.png)

This is likely a PNG file!


copy the base64 into a file named `flag.64`

![spam](images/spam_not_ham_1.png)

![spam](images/spam_not_ham_2.png)

 `base64 -d flag.64 > flag_64.png` to turn the base64 into a .png
 then -  I use `file b64.png` to check that the file type is in fact PNG image data,then and open the image 
![spam](images/spam_not_ham_3.png)

Because I am using WSL Ubuntu, I just use `explorer.exe` to open the file. 

![spam](images/spam_not_ham.png)

## Flags Over The Wire
![flags_over_the_wire](images/flags_over_the_wire_chal.png)
File provided [capture.pcap](https://metaproblems.com/f49d7959f3020161d64106e26bdf0f2e/flagsoverwire/capture.pcap) 

- In the menu: File → Export Objects → FTP-DATA...
![flags_over_the_wire](images/flags_over_the_wire_1.png)
- In the dialog that opens you see flags.zip listed. Select it and click Save…
![flags_over_the_wire](images/flags_over_the_wire_2.png)
- Save flags.zip to your disk and open it with your unzipper.  Inside we find a flags.png file
![flags_over_the_wire](images/flags_over_the_wire_3.png)

There's our flag! [REDACTED]

## Corruption
![corruption](images/corruption_chal.png)
>"Oh no! I tried downloading a picture for my upcoming conference talk but it won't open! Can you see if you can fix it and open it?
You can download it here: [corrupted.png](https://metaproblems.com/527ede842470736a9428b5bc311cc651/corrupted.png)"

Use file to identify file type (if any)
![corruption](images/corruption_1.png)
looks like a PDF.  I know a tool for that! `pdfimages`!

I used `pdfimages -list corrupted.png` to identify if there are in fact any images in this corrupted file, there are!

Then  `mkdir -p recovered/pdfimages && pdfimages -all corrupted.png recovered/pdfimages/img` to extract out and retrieve

![corruption](images/corruption_2.png)
Opening the recovered PNG we now recover our flag.
![corruption](images/Corruption_solve.png)

## All Your Files are Mine
![all_your_files](images/all_your_files_chal.png)

I use `file abc.xyz` to identify the file type
![all_your_files](images/all_your_files_1.png)

it's a zip file now I use `mv abc.xyz abc.xyz.zip` to make it a .zip 

Extract using 7zip and explore...

![all_your_files](images/all_your_files_2.png)

open evil_plan.txt and there's our flag.
![all_your_files](images/all_your_files_solve.png)

## Top Secret ##
![top_secret](images/top_secret_chal.png)
>"The folks at NSA got too tired of having to physically print out and redact documents, so they decided to try a new digital tool. Check out how good it is at doing its job on this [redacted document.](https://metaproblems.com/3de8cb5f491fd3b1fae98baabb4e6a5d/Nuclear_Codes_REDACTED.pdf)"

![top_secret](images/top_secret_1.png)

The PDF only overlays black rectangles in its content stream; the underlying JPEG still contains the unredacted text, so direct image extraction bypasses the redaction.

`pdfimages -all Nuclear_Codes_REDACTED.pdf img`
![top_secret](images/top_secret_2.png)

`tesseract img-000.jpg stdout` to find it manually in your CLI 
Nuclear_Codes_REDACTED.pdf img`
![top_secret](images/top_secret_3.png)

or just open the jpg manually


![top_secret](images/top_secret_solve.png)




## Remote Data Pwnage 2 (Part 1)
![rdp](images/remote_data_pwnage_chal.png)

>"A malicious actor compromised a machine on our network and used it as a proxy to perform other attacks and connect to other machines. Our IR team managed to recover a partial file system dump of that machine. Take a look at [Users.zip](https://range.metaproblems.com/739c7a4b6b9d8d9281bb3a4c964e68ca/Users.zip) and see if you can reconstruct anything useful."

Looking in C:\Administrator\AppData\Local\Microsoft\Terminal Server Client\Cache\ we find a .bin file
![rdp](images/remote_data_pwnage_1.png)

We can use [bmc-tools.py](https://github.com/ANSSI-FR/bmc-tools/blob/master/bmc-tools.py) to extract thousands of image fragments to try to get some clues on what was shown on the scren during the RDP session

![rdp](images/remote_data_pwnage_2.png)

The entire collage looks like this.

![rdp](images/remote_data_pwnage_3.bmp)

Very difficult to try to figure out what is going on here.

For this, we use yet another incredible tool - [RdpCacheStitcher](https://github.com/BSI-Bund/RdpCacheStitcher)

This can be quite time consuming to piece together all of these individual frames to get a full picture.  Here is a screen-shot of this [RdpCacheStitcher](https://github.com/BSI-Bund/RdpCacheStitcher) session for context

![rdp](images/remote_data_pwnage_4.png)

From here we can take frames and try to piece them together manually.  This is like putting together pieces of a puzzle but for digital forensics

There's our flag.

![rdp](images/remote_data_pwnage_solve_PNG.png) 








See you next time!

-[t4mpr](https://linkedin.com/in/smosillo)




