# Formats that work for indie games

Measured from public counts on 2026-12-29. Take the structure, never the script, the footage or the
joke: a copy is compared with the original and loses.

- [What the numbers say](#what-the-numbers-say)
- [A. Added X](#a-added-x) · [B. Crisis](#b-crisis) · [C. Dev secret](#c-dev-secret) ·
  [D. Stakes story](#d-stakes-story) · [E. The ask](#e-the-ask) · [F. Absurd loop](#f-absurd-loop) ·
  [G. Character talks](#g-character-talks)
- [Finding ideas](#finding-ideas)
- [Benchmarks](#benchmarks)
- [Leave alone](#leave-alone)

## What the numbers say

1. **One formula, many tries.** corn.dev posted 29 reels in about two weeks with a single formula. The
   best got 4.8M views, the worst 27K, the median 247K. Nobody can call the winner in advance, so keep
   the formula fixed, change one thing, and post often.
2. **The thing must read in one frame.** Ragdolls 4.8M, crowns 2.7M, tail bows 2.1M; traffic cones 27K,
   elf outfits 28K. Winners are visible at thumb size and silly in a single word.
3. **Instagram is mostly silent, YouTube talks.** The best game reels run 10 to 31 s with no voice and
   one line of text or none. Voice over wins on Shorts.
4. **Shares carry Instagram.** The 4.8M reel had 117K shares against 934 comments. Make something a
   viewer sends to one particular friend.
5. **Nobody came for the developer.** InboundShovel's introductions and "adding X to my indie game"
   videos got 17K to 181K; the series that teaches something got up to 6.5M. corn.dev's follower
   milestone reels got 38K and 77K. Lead with the game or the lesson, not with yourself.

## A. Added X

Instagram, TikTok · 9 to 12 s · no voice · seen at corn.dev, horsing_together

- One line for the whole video: **added X to my Y game**. No intro, no logo, no spoken words. The
  wishlist line goes in the post caption, not on the screen.
- One continuous shot that is already moving in frame 0, with X on everything in view.
- Camera close enough for X to fill a quarter of the frame. Something goes wrong near the end (a crash,
  a pile-up, a ragdoll). Cut right there, so the loop restarts on the laugh.
- Record in a vertical window. A landscape crop throws away two thirds of the joke.
- Make five to ten in one sitting: same line, same camera, different X.

```json
"clips": [{"file": "raw/hats.mp4", "in": 4.2, "out": 15.0}],
"titles": [{"text": "added propeller hats\nto my horse game"}]
```

## B. Crisis

Shorts first · 24 to 48 s · 75 to 150 words at 2.8 to 3.6 words a second · seen at Vedinad

| Time | Beat |
|---|---|
| 0 to 2 s | The damage, in someone else's words: a comment, a review, a player's clip. Never your intro |
| 2 to 5 s | Your reaction, short and flat |
| 5 to 30 s | Cause, then "but it gets worse", two or three times, each bigger than the last |
| last 5 s | The biggest payoff, half a sentence of call to action, and a last line that runs into the first |

- Look: a label at the top for the whole video, one-word captions in capitals with the key words
  coloured, a black card at the turn.
- It has to have happened: an exploit, a speedrunner, a bad review, a launch bug. If nothing did, use
  another format.
- "He broke my game launch in 1 day" 5.5M, "My game is in trouble" 4.7M. A calm "creating an enemy" 210K.

```json
"clips": [{"file": "raw/exploit.mp4", "out": 8}, {"gap": 0.8}, {"file": "raw/worse.mp4", "out": 14}],
"vo": {"file": "vo.mp3"},
"captions": {"words": 1, "upper": true, "highlight": ["broke", "worse"]},
"titles": [{"text": "Wait for it…", "look": "label", "end": 8}, {"text": "but it gets worse", "look": "card", "start": 8, "end": 8.8}]
```

## C. Dev secret

Shorts · 45 to 60 s · 170 to 240 words at 3.7 to 4.6 words a second · seen at InboundShovel

1. The same opening in every episode, such as "a game dev secret about hitboxes", so viewers know the series.
2. The problem, shown happening in your own game.
3. Why the obvious fix fails.
4. The technique, with its name.
5. Proof: side by side, or one number.
6. "If you're making a game, try it."

- Choose things players have felt without knowing why: unfair hits, floaty jumps, Steam pages, screen
  shake. Steam 6.5M, a hitbox trick 6.4M, resolution 4.3M.
- Look: small captions, big statement cards, a fixed border or label as the series mark, end card only in
  the last 2 s.
- Check the claim and show it running in the engine. Developers correct mistakes in the comments.

## D. Stakes story

Shorts · 55 to 115 s · 190 to 400 words at 3.3 to 3.8 words a second · seen at oakley_blade

- Premise and stakes in the first sentence, inside 2 s: what you are making, and what happens if it fails.
- Then: how it started, a problem, a fix that failed, an idea, a new problem, how it ended. The demo or
  wishlist line gets the last 5 s.
- A new picture every 1 to 2 s: gameplay, cutout, reaction, arrow, red cross. Use overlays and `zoom` on stills.
- Look: a huge title for the first 2 s, then captions of two or three words.
- One feature without stakes does not carry this length: a kickable horse 82K, a shop sound 87K. The
  same channel's "retire my parents" story got 18M.
- **The comment loop:** ask for something small, then open the next video with a viewer's answer inside
  the game. That video drew 5.6M views and 25K comments.

## E. The ask

Instagram, TikTok · 10 to 24 s · no voice

- One thing on screen and one question that takes two words to answer, or a line that names the person to
  send it to: "send this to whoever would leave you behind".
- "Main menu of my horse game" with "What do you think?" got 173K views on an account with 1,700
  followers, three times its next best. "Send this to someone who would play this with you" got 142K
  likes and 75.9K shares.
- Landscape is fine here: the whole picture on a blurred background.

```json
"clips": [{"file": "raw/menu.mp4", "out": 10, "fit": "fit"}],
"titles": [{"text": "main menu of my horse game", "look": "label"}]
```

## F. Absurd loop

Instagram, TikTok · 11 to 31 s · no voice

- Pure movement, one object behaving wrongly, or a known game played at an impossible difficulty. No
  text, or one label that stays: a title such as "Frogger: Maximum Difficulty" is the whole joke.
- A parody frame around real gameplay also works: a fake sale card, a fake patch note, a three-word objective.
- Movement cut to music. Deliver it with game sound only and add the song in the app when posting, where
  the platform's licence covers it.

## G. Character talks

Any platform · 20 to 36 s · 60 to 110 words

- A character from the game looks into the camera and talks to the viewer about their life in the game.
  They never mention "features".
- Your cloned voice with a strong tag (`[deadpan]`, `[whispers]`) is enough, word captions on.
- Close-up in the engine, head filling the middle third, something ridiculous happening behind it.

## Finding ideas

Write ten, keep three. For each, ask what a viewer sees with the sound off in the first second.

- An animal or enemy with something human: hat, shoes, job, paperwork.
- One setting at its maximum: gravity, player count, horn volume, ragdoll stiffness.
- What testers did that you never planned.
- The best or worst comment on the last video, built into the game.
- The season, two weeks early.
- What co-op friends do to each other.

## Benchmarks

Likes are the public counter. Use the table to judge a cut before posting it: which row is it, and what
does that row have that yours lacks?

| Reel | Likes | Shares | Length | What carries it |
|---|---|---|---|---|
| @bzbanli, a goose in shoes | 1M | 711K | 13 s | Absurd loop, no text |
| @darien.ink, "Frogger: Maximum Difficulty" | 861K | 135K | 31 s | Known game, one label, landscape on blur |
| @redembergames, "HYPERBALLIN'" | 478K | 137K | 25 s | Movement and music, no text |
| @goatscutty, three-word objective | 288K | 15.8K | 31 s | The rules are clear at once |
| @dinoracingxtreme, seasonal character | 269K | 303K | 13 s | Season, cut on the beat |
| @unnamed_pogo_game, one take | 167K | 16.3K | 14 s | A single mechanic, no text |
| corn.dev, "added ragdolls" | 156K | 117K | 11 s | Added X |
| @becomeanobody, fake sale card | 142K | 79.8K | 19 s | Parody frame above gameplay |
| @cogsmakesgames, "send this to someone" | 142K | 75.9K | 24 s | The ask, co-op |
| @skeletonsoccergame, hype edit | 110K | 80.6K | 11 s | Speed, logo only at the end |
| @bogwizardsofficial, wizard to camera | 96.8K | 57.5K | 36 s | Character talks, word captions |

## Leave alone

- Controversy about people: race, religion, gender, real names. It gets shares and costs the studio.
- Invented crises, sales, reviews or players. Viewers check, and Steam numbers are public.
- Other people's clips, memes with an owner, or commercial music baked into the export.
- A cloned voice of anyone but the user.
