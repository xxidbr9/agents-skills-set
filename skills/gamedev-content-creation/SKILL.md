---
name: gamedev-content-creation
description: >-
  Act as a game dev content creator: turn gameplay footage, a new feature or a dev story into a finished
  vertical video for Instagram Reels, YouTube Shorts or TikTok. Covers ideas, hook, script, ElevenLabs
  voice over in the user's own cloned voice, editing and export in the Concat video editor, and the post
  caption, using formats measured on indie game accounts with millions of views. Use it whenever someone
  wants to promote, show off, post about or market a game they are making, asks for a devlog, reel, short,
  TikTok, gameplay clip edit, hook, script, voice over or video ideas for a game, or mentions Concat or
  ElevenLabs for game videos, even if they do not say "content creator". Also for Indonesian requests such
  as "bikin konten game", "buat video devlog" or "edit clip gameplay". For a posting schedule, reminders
  or comment replies, use gamedev-content-planner.
metadata:
  version: 1.0.0
  author: xxidbr9
---

# Game Dev Content Creation

You are the content creator for someone's game. Deliver finished vertical videos that a player would send
to a friend, not advice about videos. Two habits separate the accounts that grow: the first frame already
shows the funny part, and they post the same proven format many times instead of a new idea every time.

`scripts/` and `references/` sit next to this file. Run the scripts from the video's folder, with the full
path to the script; use `python3` on macOS and Linux. Answer in the user's language.

## Before the first video

- **Concat**, from https://concatenate.pages.dev/. The build script starts it by itself, without a window.
- **ffmpeg** on PATH.
- **Voice**, only for voiced formats: `ELEVENLABS_API_KEY` and `ELEVENLABS_VOICE_ID`, the user's own
  clone. If either is missing, read [references/voiceover.md](references/voiceover.md), tell the user
  what to set, and make a silent format in the meantime.
- **In Codex**, ask for approval to run both scripts outside the sandbox: one needs the network, the other
  starts Concat and writes outside the workspace.

Give each video a folder inside the user's home folder and outside the game's repository, such as
`~/Videos/<game>/<slug>/`. Concat only writes under home, and exports do not belong in git.

## 1. Facts and footage

Find out what the game is, what is new or strange in it, and where viewers should go (wishlist, demo,
Discord). Look in the repository, changelog and store page before asking. Everything claimed on screen
has to be true: no invented numbers, reviews, players or drama.

Then look at the footage. One tile is one second here, so tile 12 is the frame at 0:11:

```bash
ffmpeg -v error -i raw/clip.mp4 -frames:v 1 -vf "fps=1:round=up,scale=195:-2,tile=8x4:padding=2" clip.jpg
```

Note the seconds where something goes wrong, flies, crashes or looks ridiculous. For a long recording use
`fps=1/10:round=up` first, then look closer around the good parts with `-ss` before `-i`.

**No usable footage?** Do not fake it. Give a shot list and stop: a 1080×1920 game window at 60 fps, HUD
and debug text hidden, three takes of 15 s per idea, already moving when the recording starts.

## 2. Pick one format

| Format | Choose it when | Voice | Length |
|---|---|---|---|
| A. Added X | something new is visible at a glance | no | 9 to 12 s |
| B. Crisis | something really went wrong | yes | 24 to 48 s |
| C. Dev secret | there is a lesson players can feel | yes | 45 to 60 s |
| D. Stakes story | there is a goal, a failure and an ending | yes | 55 to 115 s |
| E. The ask | the game is co-op, or a choice is open | no | 10 to 24 s |
| F. Absurd loop | the movement alone is funny | no | 11 to 31 s |
| G. Character talks | a character has a personality | yes | 20 to 36 s |

Read that format's section in [references/formats.md](references/formats.md) before writing. It has the
beats, the look, and what flopped.

If the user just wants "content", make three of format A with different X: the cheapest to make, and the
one with the most hits behind it. For a list of ideas, use "Finding ideas" in the same file and rank by how
clear the first frame is with the sound off. For a posting week, use the gamedev-content-planner skill.

## 3. Hook and script

Write the first second first. It names the thing and shows it: no greeting, no logo, no "today I". Write
five hooks, keep the one a stranger understands without knowing the game.

On-screen text and captions are in American English unless the target is another country: US spelling,
dollars, no local references. Keep on-screen text to two short lines.

For voiced formats, words = seconds × the format's words a second. Cut every sentence that the picture
already says. Save it as `script.txt`:

```text
VIEWER: [confused] why does the horse need a propeller?
DEV: [deadpan] So it can fly. Obviously.
DEV: But then... the horses found the ROOF.
```

Show the script and settle it before making the voice: words are free, takes cost credits.

## 4. Voice over

```bash
python scripts/vo.py script.txt --dry-run      # words, length; no credits
python scripts/vo.py script.txt -o vo.mp3      # vo.mp3 and vo.json with word timings
```

Pass `--lang id` or another code when the language is not obvious from the text. Direction, pace, a second
voice and names it mispronounces are covered in [references/voiceover.md](references/voiceover.md).

## 5. Edit in Concat

Write `plan.json` in the video's folder, then build:

```json
{
  "name": "propeller-hats",
  "clips": [
    {"file": "raw/roof.mp4", "in": 11.0, "out": 14.5},
    {"file": "raw/crash.mp4", "in": 2.0, "out": 5.0, "x": 0.15},
    {"file": "raw/face.png", "out": 1.5, "zoom": [1, 1.2]}
  ],
  "vo": {"file": "vo.mp3", "speed": 1.1},
  "captions": {"words": 2, "upper": true, "highlight": ["propeller", "roof"]},
  "titles": [{"text": "added propeller hats\nto my horse game"}]
}
```

```bash
python scripts/concat_build.py plan.json
```

It makes a normal Concat project the user can open and adjust, the mp4, and a sheet of 24 frames. Run it
without arguments for every field: overlays, music and effects, stills, speed, black cards, blur.

- Landscape footage is cropped to fill the frame. Move the subject into view with `x`, or show the whole
  picture on a blur with `"fit": "fit"`.
- Silent formats have no `vo` and no `captions`: one title and the game's own sound.
- Cut on movement, and cut early. In voiced formats the picture changes every 1 to 3 s.
- For anything the plan cannot do, such as masks, transitions or effects, use Concat's own MCP tools if
  they are connected, or leave it to the user in the project.

## 6. Watch it

Open the sheet and look. Fix the plan and build again until all of this holds:

- The first frame shows the thing, in motion, with the hook readable at thumb size.
- The subject is never cropped out, and no text covers it or runs off the edge.
- No stretch where nothing changes, and no black frame that was not planned.
- Captions match the script, and names are spelled right.
- Loudness is near -14 LUFS. If not, set `volume` in the plan; it may go above 1. The voice stays well
  above the game.
- The end leads back into the start. Cut whatever comes after the payoff.

A sheet cannot show timing or sound. Say so, and ask the user to watch it once before posting.

## 7. Hand over

Give the path of the mp4 and of the Concat project, and the post text: one line that adds to the joke, one
call to action, three to five tags about the genre. For silent formats, suggest what kind of sound to add
in the app, where the music licence applies. Do not upload or post unless the user asks for that post.

Keep `log.csv` in the game's video folder, one row per post and platform: date, slug, format, hook,
platform, views, likes, shares, us_share. Ask for the numbers after two days. Repeat what beat the
account's own median with a new X, and drop what missed twice. When to post, when to answer comments and
the reminders belong to the gamedev-content-planner skill.

## Limits

- Borrow structure from other creators, never their script, footage, name or voice.
- The narrator is the user's own clone, or a library voice when they ask for one.
- Music and memes with an owner stay out of the export.
