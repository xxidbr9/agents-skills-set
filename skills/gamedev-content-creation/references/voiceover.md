# Voice over in the user's own cloned voice

The narrator is the user's own clone. Checked against the ElevenLabs documentation on 2026-12-29, model
`eleven_v4`.

## Make the clone (the user does this, once)

On elevenlabs.io: Voices, the plus button, then one of these.

| | Instant clone | Professional clone |
|---|---|---|
| Audio needed | 1 to 2 minutes; more than 3 does not help | 20 to 30 minutes at least, more is better |
| Ready | in seconds | after a voice check and usually 3 to 6 hours of training |
| Plan | see the current pricing page | Creator or higher |

Start with the instant clone. Move to the professional one when voiced videos become a habit.

- **The clone copies the performance, not just the sound.** Read a Shorts script the way it should sound
  in the video: quick, amused, close to the microphone, one style from start to end. A calm reading makes
  a calm clone that no tag fully wakes up.
- A quiet room, one speaker, no music, no echo. v4 reproduces noise faithfully too.
- MP3 at 192 kbps, loudness between -23 and -18 LUFS, peaks at -3 dBTP.
- **Accent:** v4 speaks the language of the script like a native. A clone recorded in Indonesian speaks
  English without an Indonesian accent. To keep the accent, record in English, or use a professional
  clone with `--clone-strength 0.5`.
- Only the user's own voice, or one whose owner agreed.

## Connect it

The user sets both as environment variables and restarts the terminal or app. Never ask for the key in
chat, print it, or write it to a file.

- `ELEVENLABS_API_KEY`: from Settings, API keys. Limit it to text to speech and voices, with a credit cap.
- `ELEVENLABS_VOICE_ID`: the clone's id, from `python scripts/vo.py --voices`.

## Direct it

v4 has no speed or style setting and ignores SSML. What works:

- **Tags** where the delivery changes: `[excited]` `[sarcastic]` `[deadpan]` `[curious]` `[whispers]`
  `[sighs]` `[laughs]` `[mischievously]`. One per line is plenty. Describe a voice, because a tag like
  `[explosion]` is taken as a sound effect.
- **Ellipses** for a pause, **CAPITALS** for one stressed word.
- **Writing for the ear:** short sentences, contractions, numbers as words. Read it aloud first.
- `--stability 0.35` for a livelier read, higher when takes wander. The default is 0.5.
- Another take: a new `--seed`. Each take spends credits, and files are numbered, never overwritten.

**Pace.** `vo.py` prints the words a second it got. Put target divided by actual into `vo.speed` in the
plan, between 0.9 and 1.25; Concat keeps the pitch and the captions follow. No new take needed.

**Two parts.** Give the commenter a row of their own (`VIEWER: ...`). One person playing both with
different tags is funny by itself; for a second voice pass `--voice VIEWER=<id from --voices search>`.

**Names it mispronounces.** Respell them in the script ("Mega-bonk"), then correct the word's `text` in
the `.json`, which is what the captions show.

## No clone yet

`--dry-run` gives word counts and length without a key or credits, and formats A, E and F need no voice
at all. Make those first instead of waiting.

## AI labels

YouTube lists cloning your own voice for voice overs among the things that need no AI disclosure. TikTok
and Instagram have their own rules: check them before the first voiced post.
