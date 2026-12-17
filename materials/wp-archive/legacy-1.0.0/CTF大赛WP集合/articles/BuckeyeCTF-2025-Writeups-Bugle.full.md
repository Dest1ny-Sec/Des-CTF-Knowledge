---
title: "Bugle"
contest: "BuckeyeCTF-2025-Writeups"
year: "2025"
difficulty: "medium"
vuln_type: "forensic"
attack_chain: "|"
key_payload: "ctf{myanswerhere}"
one_liner: "Bugle"
lesson: "|"
quality: "medium"
full_path: "BuckeyeCTF-2025-Writeups-Bugle.full.md"
meta_path: "BuckeyeCTF-2025-Writeups-Bugle.meta.md"
images_removed: true
images_removed_count: 17
schema_version: "v3.1.0-GitHub-Import"
summary: "Bugle"
category: "forensic"
subcategory: "forensic"
time_required: "medium"
difficulty_score: 3
code_blocks_count: 0
images_count: 17
last_verified: "2026-09-24"
contest_type: "open"
wp_url: "https://github.com/t4mpr/ctf-writeups/blob/main/BuckeyeCTF-2025-Writeups/Bugle.md"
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

# Bugle

## Buckeye CTF 2025 - Bugle Walkthrough

### Forensics / Bugle
![Bugle](images/Bugle_chal.png)

> Toby Vulpine must have had a stroke when he made this.
>> Wrap the answer in bctf{...}, for example bctf{myanswerhere}

File provided: [`Bugle.mp3`](files/Bugle.mp3)

This was a fun challenge.  We're provided with an mp3 audio file that sounds like a trumpet playing a song.
If we analyze the audio file through various Spectogram Analysis tools, nothing obvious comes to mind.

## Morse Code

- Google defines **Morse code** as `an alphabet or code in which letters are represented by combinations of long and short signals of light or sound.`

- **Morse Code** is a form of encoding can be integrated into steganographic methods by hiding the Morse code signals within an innocuous "cover" medium in a way that conceals the very existence of a hidden message can be delivered in many formats, spikes in volume, light, patterns, tones...

## Audio File Analysis

We can start by simply listening to and viewing the audio in any DAW or audio visualization tool.  

- Let's start with Sonic Visualizer

<img src="https://github.com/t4mpr/ctf-writeups/blob/main/BuckeyeCTF-2025-Writeups/images/Bugle_Sonic_1.png?raw=true" alt="BuckeyeCTF" width="70%"/>

Hmmm...Nothing too obvious here.  However, we do see some clean breaks in-between notes.  This could be an indicator that this may be morse code.  

> ##### When analyzing Morse Code, we need SOMETHING in between `-` and `.` - A space, a consistent break.  Something to tell us where to separate each character.

If we load this up into an online tool [MusicGram](https://musitools.xyz/musigram/),
  we see further confirmation of **Morse Code**


![MusicGram](images/Bugle_MusicGram_Rawpng.png)

*"How is this Morse Code?"*  You may ask...

## Let's take a closer look...



Load the .mp3 into your DAW *(Digital Audio Workstation)* of choice...
- For this example, I use **Ableton 12**

![Bugle-Ableton](images/Bugle_Ableton_1st.png)
##### Let's organize these notes by color and time & remove the negative space.
![Bugle](images/Bugle_Chopped_2.png)
##### ...Now do you see it?
﴾͡๏̯͡๏﴿ 
![Bugle-Ableton](images/Bugle_Ableton_1.png)

#### ...How about now?


![Bugle_2](images/Bugle%20First%20Notes.png)
### Aha! NOW we're getting the hang of it! 
( ━☞´◔‿ゝ◔`)━☞ ![bugle](images/Bugle_Ableton_small.png)
#### 



 > In  Ableton Grid view, a 1/4 of a bar is shown by zooming in. Notice the two different shades of grey and the amount of space(time) a green clip takes up compared to a green clip.  If you're not familiar with Ableton, just think of one of those grey blocks as one quarter of a bar.

##### I think we got it! 
![Bugle_Ableton](https://github.com/t4mpr/ctf-writeups/blob/main/BuckeyeCTF-2025-Writeups/images/Bugle_Color_Chop.png?raw=true)
- ##### <span style="color:#A370FF">Notes</span> that play for <span style="color:#A370FF">1/4 of a bar</span> represents a `-`  
 
- ##### <span style="color:#39FF14">Notes</span> that play for <span style="color:#39FF14">1/8 of a bar</span> represent a `.` 




I chopped each note individually and cut all of the negative space to isolate each character.  This helped me visualize the `-`'s and `.`'s

> I've included the [Chopped Bugle Audio](files/Bugle_chopped.mp3) file here as well.

 If you go through the entire audio file, listening to each note and color-coding them for easy visualization, you'll end up with `-- --- .-. ... . .- .-.. .-.. .- .-.. --- -. --.`

You can then use [CyberChef](https://gchq.github.io/CyberChef/#recipe=From_Morse_Code('Space','Line%20feed')&input=LS0gLS0tIC4tLiAuLi4gLiAuLSAuLS4uIC4tLi4gLi0gLi0uLiAtLS0gLS4gLS0u&ieol=CRLF) or another Morse Code Decoder to recover the decoded message.



## Visual Representation


![Bugle](images/Bugle%20First%20Notes_MOR.png)
![Bugle_2](images/Bugle_Middle_Notes_SEAL.png)
![Bugle_3](images/Bugle_Middle_Notes_LAL.png)
![Bugle_4](images/Bugle_LAST%20NOTES_Notes_ONG.png)


## Alternative Solution

Rather than having to load the audio into a DAW, chop the notes up and color-code everything while manually listening and taking notes. You could use the [Musicgram spectrogram tool](https://musitools.xyz/musigram/) and decode the morse just by looking at it...

But *"How?"* You may ask... 
##### 

###### (ง'̀-'́)ง ![Bugle_1](images/Bugle_Musicgram.jpg)

- This is important when trying to decode morse, **knowing where the breaks are**, otherwise you'll end up something totally different than what is intended to be decoded.
- If you don't understand where the breaks are, you may end up convincing yourself that **it's not Morse Code.  (╯°□°）╯︵ ┻━┻** 

#### Visual Representation of Bugle.mp3 decoded using [musitools.xyz/musigram](https://musitools.xyz/musigram/)

###### ♪~ ᕕ(ᐛ)ᕗ![Bugle](images/Bugle_Musicgram_Drawn_w_Letters.png)



## Conclusion

Flag - `bctf{MORSEALLALONG}`

- Shout out to the [Buckeye CTF](https://pwnoh.io/) Staff for putting on a great event

- And of course my team, [L3ak](https://l3ak.team/) for coming in 1st place in the Open Division ![L3ak](images/L3ak.png)



##### *If you enjoyed this walkthrough.  Please give this repo a ⭐ and follow my GitHub for more*
###### Feel free to DM me on Discord or LinkedIn if you have any questions.

 [![Discord](https://img.shields.io/badge/Discord-t4mpr-blue?logo=discord&style=for-the-badge)](https://discordapp.com/users/780642255508865044)
[![LinkedIn](https://img.shields.io/badge/LinkedIn-Connect-blue?style=for-the-badge&logo=linkedin)](https://linkedin.com/in/smosillo)

## Helpful Morse Code Resources

- [musitools.xyz/musigram](https://musitools.xyz/musigram/)

- [https://morsecode.world/](https://morsecode.world/)
- [Cyber Chef](https://gchq.github.io/CyberChef/#recipe=From_Morse_Code('Space','Line%20feed')&input=LS0gLS0tIC4tLiAuLi4gLiAuLSAuLS4uIC4tLi4gLi0gLi0uLiAtLS0gLS4gLS0u&ieol=CRLF)