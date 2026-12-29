#!/usr/bin/env python3
"""ElevenLabs voice over with word timings. Standard library only.

  python vo.py --voices                    your own voices (clones) and their ids
  python vo.py --voices narrator           search every voice you can use
  python vo.py script.txt --dry-run        length and characters, spends no credits
  python vo.py script.txt -o vo.mp3        writes vo.mp3 and vo.json (word timings)
  python vo.py --selftest

script.txt holds one spoken line per row as "SPEAKER: words", speaker in capitals.
[tags] direct the delivery and never reach the captions. Rows starting with # are skipped.

  DEV: [deadpan] I added hats to my horse game.
  VIEWER: [confused] why does the horse need a propeller?

Every speaker uses ELEVENLABS_VOICE_ID (your own clone) unless --voice VIEWER=<voice id>.
ELEVENLABS_API_KEY and ELEVENLABS_VOICE_ID are read from the environment only.
"""
import argparse
import base64
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API = "https://api.elevenlabs.io"
MAX_CHARS = 2000  # ElevenLabs' own ceiling for a reliable dialogue request


def parse(text):
    lines = []
    for n, row in enumerate(text.splitlines(), 1):
        row = row.strip()
        if not row or row.startswith("#"):
            continue
        m = re.match(r"([A-Z][A-Z0-9_ ]*):\s*(\S.*)", row)
        if not m:
            sys.exit(f"line {n}: expected 'SPEAKER: words' with the speaker in capitals, got: {row}")
        lines.append((m[1], m[2]))
    return lines or sys.exit("the script has no spoken lines")


def spoken(text):
    return re.sub(r"\[[^\]]*\]", " ", text).split()


def words(response, speakers):
    """Word timings from the per-character alignment, without [tags], split between speakers."""
    a = response["alignment"]
    owner = {i: s["dialogue_input_index"] for s in response["voice_segments"]
             for i in range(s["character_start_index"], s["character_end_index"])}
    out, word, in_tag, last = [], None, False, 0
    for i, (c, start, end) in enumerate(zip(a["characters"], a["character_start_times_seconds"],
                                            a["character_end_times_seconds"])):
        who = owner.get(i, last)
        if who != last:  # lines are joined without a space, so a new speaker ends the word
            word, in_tag, last = None, False, who
        if c in "[]" or in_tag or c.isspace():
            in_tag = c == "[" or (in_tag and c != "]")
            word = None
            continue
        if word is None:
            word = {"text": "", "start": start, "end": end, "speaker": speakers[who]}
            out.append(word)
        word["text"] += c
        word["end"] = end
    return [w for w in out if re.search(r"\w", w["text"])]


def call(path, body=None):
    key = os.environ.get("ELEVENLABS_API_KEY") or sys.exit(
        "ELEVENLABS_API_KEY is not set. Create a key at https://elevenlabs.io/app/settings/api-keys "
        "and set it as an environment variable yourself; never paste it into a chat or a file.")
    request = urllib.request.Request(API + path, json.dumps(body).encode() if body else None,
                                     {"xi-api-key": key, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=300) as reply:
            return json.load(reply)
    except urllib.error.HTTPError as e:
        sys.exit(f"ElevenLabs answered {e.code}: {e.read().decode(errors='replace')[:600]}")
    except urllib.error.URLError as e:
        sys.exit(f"cannot reach ElevenLabs: {e.reason}")


def list_voices(search):
    query = {"page_size": 100, **({"search": search} if search else {"voice_type": "personal"})}
    found = call("/v2/voices?" + urllib.parse.urlencode(query))["voices"]
    for v in found:
        print(v["voice_id"], v.get("category", ""), v["name"], sep="\t")
    if not found:
        print("no voices found" + ("" if search else "; make a clone first, see references/voiceover.md"))


def unused(path):
    """A path nothing sits at yet: a paid take is never overwritten."""
    n, free = 2, path
    while free.exists() or free.with_suffix(".json").exists():
        free, n = path.with_stem(f"{path.stem}-{n}"), n + 1
    return free


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("script", nargs="?", type=Path)
    p.add_argument("-o", "--output", type=Path, default=Path("vo.mp3"))
    p.add_argument("--voice", action="append", default=[], metavar="SPEAKER=ID")
    p.add_argument("--lang", help="language code such as en or id; detected when absent")
    p.add_argument("--stability", type=float, help="0-1, default 0.5; lower is more expressive")
    p.add_argument("--clone-strength", type=float, help="0-1, professional clones only")
    p.add_argument("--seed", type=int, help="change it for another take")
    p.add_argument("--model", default="eleven_v4")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--voices", nargs="?", const="", metavar="SEARCH")
    p.add_argument("--selftest", action="store_true")
    a = p.parse_args()
    if a.selftest:
        return selftest()
    if a.voices is not None:
        return list_voices(a.voices)
    if not a.script:
        p.error("give a script file")

    lines = parse(a.script.read_text(encoding="utf-8-sig"))
    chosen = dict(v.partition("=")[::2] for v in a.voice)
    speakers = list(dict.fromkeys(s for s, _ in lines))
    if set(chosen) - set(speakers):
        sys.exit(f"--voice names {sorted(set(chosen) - set(speakers))}, but the script has {speakers}")
    chars, count = sum(len(t) for _, t in lines), sum(len(spoken(t)) for _, t in lines)
    print(f"{count} words, {chars} characters, about {count / 3:.0f} s at 3 words a second")
    if chars > MAX_CHARS:
        sys.exit(f"over {MAX_CHARS} characters, where ElevenLabs may cut the audio short: trim the script")
    if a.dry_run:
        return
    ids = {s: chosen.get(s) or os.environ.get("ELEVENLABS_VOICE_ID") for s in speakers}
    if not all(ids.values()):
        sys.exit("no voice for " + ", ".join(s for s in speakers if not ids[s]) +
                 ": set ELEVENLABS_VOICE_ID to your clone's id (see --voices) or pass --voice SPEAKER=ID")

    settings = {"stability": a.stability, "clone_strength": a.clone_strength}
    body = {"inputs": [{"text": t, "voice_id": ids[s]} for s, t in lines], "model_id": a.model,
            "language_code": a.lang, "seed": a.seed,
            "settings": {k: v for k, v in settings.items() if v is not None} or None}
    response = call("/v1/text-to-dialogue/with-timestamps", {k: v for k, v in body.items() if v is not None})

    out = unused(a.output)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(base64.b64decode(response["audio_base64"]))  # first: it is already paid for
    timed = words(response, [s for s, _ in lines]) if response.get("alignment") else []
    length = max((s["end_time_seconds"] for s in response["voice_segments"]), default=0)
    out.with_suffix(".json").write_text(json.dumps({"duration": length, "words": timed}, ensure_ascii=False, indent=1),
                                        encoding="utf-8")
    print(f"{out}: {length:.1f} s, {len(timed) / length if length else 0:.1f} words a second")
    if not timed:
        print("ElevenLabs sent no timings for this take, so it cannot be captioned automatically")


def selftest():
    lines = parse("# note\nDEV: [dead pan] Hats, OK?\n\nVIEWER: Why… [sighs]\n")
    assert lines == [("DEV", "[dead pan] Hats, OK?"), ("VIEWER", "Why… [sighs]")]
    assert spoken(lines[0][1]) == ["Hats,", "OK?"]
    text = "".join(t for _, t in lines)
    cut = len(lines[0][1])
    fake = {"voice_segments": [
                {"dialogue_input_index": 0, "character_start_index": 0, "character_end_index": cut},
                {"dialogue_input_index": 1, "character_start_index": cut, "character_end_index": len(text)}],
            "alignment": {"characters": list(text),
                          "character_start_times_seconds": [i / 10 for i in range(len(text))],
                          "character_end_times_seconds": [(i + 1) / 10 for i in range(len(text))]}}
    got = words(fake, ["DEV", "VIEWER"])
    assert [(w["text"], w["speaker"]) for w in got] == [("Hats,", "DEV"), ("OK?", "DEV"), ("Why…", "VIEWER")], got
    assert (got[0]["start"], got[0]["end"]) == (1.1, 1.6), got[0]
    print("ok")


if __name__ == "__main__":
    main()
