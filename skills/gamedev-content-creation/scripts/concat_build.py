#!/usr/bin/env python3
"""Build a vertical video in Concat from a JSON plan, export it, and lay its frames on one sheet.
Standard library only; ffmpeg on PATH for the sheet and the loudness reading.

  python concat_build.py plan.json
  python concat_build.py --selftest

Writes beside the plan (which must be inside your home folder): <name>/, a Concat project to open and
fine-tune by hand, <name>.mp4 and <name>.jpg. A name in use gets a number; nothing is overwritten.

Plan fields. File paths are relative to the plan, times are seconds, x and y are shares of the frame
from its centre (positive is right and down).

  name        project and file name
  size, fps   [1080, 1920] and 60 unless given
  background  behind clips that do not fill the frame: "blur" (default), "black" or "#rrggbb"
  clips       the picture, back to back: file, in, out (for a still, out is how long it stays) and
              optionally speed, volume, x, y, zoom [from, to], fit "fill" (default, crops the sides)
              or "fit" (whole picture), or scale (1 = whole picture). {"gap": 1} is a black pause.
  overlays    pictures over the clips: the same fields plus at; whole picture unless scale is given
  vo          file, at, speed, volume. Word timings are read from the .json beside the file
  audio       music and effects: file, at, in, out, speed, volume, fade; cut where the picture ends
  captions    from the vo: words (3 per caption), y (0.21), size (0.042), upper, highlight [words],
              color of the highlighted words ("#ffe600")
  titles      text, look, start, end, y, size; from 0 to the end unless given. Looks: "hook" white with an
              outline, "label" black on a white plate (break long lines with \\n), "card" big in the middle
"""
import json
import os
import re
import shutil
import subprocess
import sys
from math import floor
from pathlib import Path

CLIP = {"file", "in", "out", "speed", "volume", "x", "y", "zoom", "fit", "scale"}
FIELDS = {
    "clips": CLIP | {"gap"},
    "overlays": CLIP | {"at"},
    "vo": {"file", "at", "speed", "volume"},
    "audio": {"file", "at", "in", "out", "speed", "volume", "fade"},
    "captions": {"words", "y", "size", "upper", "highlight", "color"},
    "titles": {"text", "look", "start", "end", "y", "size"},
}
LOOKS = {  # height on the frame, style
    "hook": (-0.33, {"fontSize": 0.04, "fontWeight": 800, "strokeWidth": 0.004, "maxWidth": 0.84}),
    "label": (-0.33, {"fontSize": 0.03, "color": "#000000", "background": "#ffffff", "shadow": False}),
    "card": (0, {"fontSize": 0.06, "fontWeight": 900, "strokeWidth": 0.004, "maxWidth": 0.84, "textCase": "upper"}),
}
STILL = 5  # seconds Concat gives a still


def executable():
    for path in (os.environ.get("CONCAT_EXE"), r"C:\Program Files\Concat\concat.exe",
                 os.path.expandvars(r"%LOCALAPPDATA%\Programs\Concat\concat.exe"),
                 "/Applications/Concat.app/Contents/MacOS/concat", "/usr/bin/concat"):
        if path and Path(path).is_file():
            return path
    sys.exit("Concat not found: install it from https://concatenate.pages.dev/ or set CONCAT_EXE")


class Concat:
    """One session with Concat's own MCP server. Headless, so a window the user is editing in is left alone."""

    def __init__(self):
        self.process = subprocess.Popen([executable(), "--mcp", "headless"], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, encoding="utf-8")
        self.count, self.project = 0, None
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {},
                                    "clientInfo": {"name": "gamedev-content-creation", "version": "1"}})
        self.write({"method": "notifications/initialized"})

    def __enter__(self):
        return self

    def __exit__(self, *_):
        if self.project:  # also after a failure: a project left open here cannot be opened in the window
            project, self.project = self.project, None
            self.tool("project_close", path=project, save=True)
        self.process.stdin.close()
        self.process.wait(timeout=30)

    def write(self, message):
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
        self.process.stdin.flush()

    def request(self, method, params):
        self.count += 1
        self.write({"id": self.count, "method": method, "params": params})
        for line in self.process.stdout:
            reply = json.loads(line)
            if reply.get("id") == self.count and "method" not in reply:
                return reply
        sys.exit("Concat closed the connection")

    def tool(self, tool, /, **arguments):
        reply = self.request("tools/call", {"name": tool, "arguments": arguments})
        result = reply.get("result") or {"isError": True, "content": [{"text": str(reply.get("error"))}]}
        if result.get("isError"):
            sys.exit(f"Concat refused {tool} {json.dumps(arguments)[:300]}: {result['content'][0]['text']}")
        return result.get("structuredContent")

    def edit(self, **command):
        return self.tool("edit_apply", path=self.project, command=command)


def items(plan, part):
    value = plan.get(part) or []
    return [value] if isinstance(value, dict) else value


def load(path):
    plan = json.loads(path.read_text(encoding="utf-8-sig"))
    plan.setdefault("name", path.stem)
    wrong = [f"unknown field {k!r}" for k in plan if k not in {"name", "size", "fps", "background", *FIELDS}]
    if not re.fullmatch(r"\w[\w .-]*", plan["name"]):
        wrong.append("name: letters, digits, spaces, dots and dashes only")
    if not re.fullmatch(r"blur|black|#[0-9a-fA-F]{6}", plan.setdefault("background", "blur")):
        wrong.append('background: "blur", "black" or "#rrggbb"')
    if not plan.get("clips"):
        wrong.append("clips: at least one is needed")
    for part, known in FIELDS.items():
        for n, item in enumerate(items(plan, part)):
            wrong += [f"{part}[{n}]: unknown field {k!r}, known are {sorted(known)}" for k in item if k not in known]
            if "file" in item:
                item["file"] = str((path.parent / Path(item["file"]).expanduser()).resolve())
                if not Path(item["file"]).is_file():
                    wrong.append(f"{part}[{n}]: no such file {item['file']}")
            elif "file" in known and "gap" not in item:
                wrong.append(f"{part}[{n}]: needs a file")
            if part == "titles" and (item.get("look", "hook") not in LOOKS or not item.get("text")):
                wrong.append(f"titles[{n}]: needs text, and a look out of {sorted(LOOKS)}")
    if "captions" in plan and not plan.get("vo"):
        wrong.append("captions: need a vo, use titles for silent videos")
    if wrong:
        sys.exit("\n".join(wrong))
    return plan


def cut(item, media, at, fps, end=None):
    """Source in and out points, and where the item ends on the timeline, on whole frames so cuts leave no gap."""
    total, speed = media["duration"], item.get("speed", 1)
    first, last = item.get("in", 0), item.get("out", total or STILL)
    if not 0 <= first < last or (total and last > total + 0.05) or speed <= 0:
        sys.exit(f"{item['file']}: in {first}, out {last}, speed {speed} does not fit its {total} s")
    stop = floor((at + (min(last, total or last) - first) / speed) * fps + 1e-6) / fps
    if end is not None:
        stop = min(stop, end)
    if stop <= at:
        sys.exit(f"{item['file']}: nothing of it is left at {at:.2f} s")
    return first, first + (stop - at) * speed, stop


def framed(item, media, size, fit):
    """Concat's scale for a picture: 1 shows all of it, anything above crops."""
    ratio = media["video"]["width"] * size[1] / (media["video"]["height"] * size[0])
    return item.get("scale") or (max(ratio, 1 / ratio) if item.get("fit", fit) == "fill" else 1)


def cues(words, most=3, at=0, speed=1):
    """Captions of up to `most` words, broken at sentence ends, pauses and speaker changes."""
    groups = []
    for w in words:
        last = groups[-1][-1] if groups else None
        if (not last or len(groups[-1]) >= most or last["speaker"] != w["speaker"]
                or last["text"][-1] in ".!?…" or w["start"] - last["end"] > 0.35):
            groups.append([])
        groups[-1].append(w)
    out = []
    for group, following in zip(groups, groups[1:] + [None]):
        end = group[-1]["end"] + 0.2
        if following and following[0]["start"] < end + 0.2:  # hold through short pauses, so nothing flickers
            end = following[0]["start"]
        out.append({"start": at + group[0]["start"] / speed, "end": at + max(end, group[0]["start"] + 0.05) / speed,
                    "text": " ".join(w["text"] for w in group).rstrip(".,;:")})
    return out


def marks(text, chosen):
    """Character ranges of the chosen words in a caption."""
    chosen = {re.sub(r"\W", "", w).lower() for w in chosen}
    return [m.span() for m in re.finditer(r"\S+", text) if re.sub(r"\W", "", m[0]).lower() in chosen]


def unused(folder, name):
    n, free = 2, name
    while any((folder / (free + ending)).exists() for ending in ("", ".mp4", ".jpg")):
        free, n = f"{name}-{n}", n + 1
    return free


def build(path):
    path = path.resolve()
    plan, folder = load(path), path.parent
    size, fps, vo = plan.get("size", [1080, 1920]), plan.get("fps", 60), plan.get("vo")
    with Concat() as concat:
        files = dict.fromkeys(i["file"] for part in FIELDS for i in items(plan, part) if "file" in i)
        media = {f: concat.tool("media_probe", path=f) for f in files}

        # Everything is worked out before a project exists, so a bad plan leaves nothing behind.
        picture, at = [], 0
        for clip in plan["clips"]:
            if "gap" in clip:
                at = floor((at + clip["gap"]) * fps + 1e-6) / fps
                continue
            first, last, stop = cut(clip, media[clip["file"]], at, fps)
            picture.append((clip, first, last, at))
            at = stop
        end, spoken = at, []
        if vo:
            timings = Path(vo["file"]).with_suffix(".json")
            spoken = json.loads(timings.read_text(encoding="utf-8"))["words"] if timings.is_file() else []
            if "captions" in plan and not spoken:
                sys.exit(f"captions: no word timings in {timings}, make the voice over with vo.py")
            talk = spoken[-1]["end"] if spoken else media[vo["file"]]["duration"]
            silence = end - vo.get("at", 0) - talk / vo.get("speed", 1)
            if silence < -0.05:
                sys.exit(f"the voice needs {-silence:.1f} s more picture: add clips or raise vo.speed")
        timed = {part: [(i, *cut(i, media[i["file"]], i.get("at", 0), fps, end))
                        for i in sorted(items(plan, part), key=lambda i: i.get("at", 0))]
                 for part in ("overlays", "vo", "audio")}

        name = unused(folder, plan["name"])
        concat.tool("project_create", location=str(folder), name=name,
                    video={"width": size[0], "height": size[1], "rateNum": fps, "rateDen": 1})
        concat.project = str(folder / name)
        ids = {f: concat.tool("media_import", path=concat.project, file=f)["createdId"] for f in files}
        timeline = concat.tool("timeline_read", path=concat.project)["timeline"]
        background = {"blur": {"kind": "blur", "amount": 0.6}, "black": {"kind": "none"}}
        concat.tool("timeline_background", path=concat.project, timelineId=timeline["id"],
                    background=background.get(plan["background"]) or {"kind": "color", "color": plan["background"]})

        def place(item, first, last, lane, at):
            clip = concat.edit(op="addClip", mediaId=ids[item["file"]], trackId=lane, start=at)["createdId"]
            if first:
                concat.edit(op="trimClip", clipId=clip, edge="start", delta=first)
                concat.edit(op="moveClips", moves=[{"clipId": clip, "start": at}])
            concat.edit(op="trimClip", clipId=clip, edge="end",
                        delta=last - (media[item["file"]]["duration"] or STILL))
            if item.get("speed", 1) != 1:
                concat.edit(op="setClipSpeed", clipId=clip, speed=item["speed"])
            return clip

        def show(clip, item, fit):
            scale = framed(item, media[item["file"]], size, fit)
            concat.edit(op="setClipTransform", clipId=clip, scale=scale,
                        offsetX=item.get("x", 0), offsetY=item.get("y", 0))
            for at, zoom in enumerate(item.get("zoom", [])):
                concat.edit(op="setClipKey", clipId=clip, property="scale", at=at, value=scale * zoom)

        base = timeline["tracks"][-1]["id"]
        for item, first, last, at in picture:
            clip = place(item, first, last, base, at)
            show(clip, item, "fill")
            # Under a voice the game is turned down, not off: its sounds are half the joke.
            concat.edit(op="updateClip", clipId=clip, patch={"volume": item.get("volume", 0.25 if vo else 1)})

        def lanes(part, bottom):
            """Each item with the first lane that is free when it starts."""
            busy = []
            for item, first, last, stop in timed[part]:
                at = item.get("at", 0)
                lane = next((x for x in busy if x[1] <= at), None)
                if not lane:
                    lane = [concat.edit(op="addTrack", bottom=bottom)["createdId"], 0]
                    busy.append(lane)
                lane[1] = stop
                yield item, place(item, first, last, lane[0], at)

        for item, clip in lanes("overlays", False):
            show(clip, item, "fit")
            concat.edit(op="updateClip", clipId=clip, patch={"volume": item.get("volume", 0)})
        for item, clip in lanes("vo", True):
            concat.edit(op="updateClip", clipId=clip, patch={"volume": item.get("volume", 1), "preservePitch": True})
        for item, clip in lanes("audio", True):
            concat.edit(op="updateClip", clipId=clip, patch={
                "volume": item.get("volume", 0.2 if vo else 1), "fadeOut": item.get("fade", 0)})

        for title in items(plan, "titles"):
            start, (y, style) = title.get("start", 0), LOOKS[title.get("look", "hook")]
            concat.tool("title_add", path=concat.project, start=start, above=True,
                        duration=min(title.get("end", end), end) - start, offsetY=title.get("y", y),
                        style={**style, "content": title["text"], "fontSize": title.get("size", style["fontSize"])})
        if "captions" in plan:
            look = plan["captions"]
            lane = concat.tool("captions_add", path=concat.project, offsetY=look.get("y", 0.21),
                               captions=cues(spoken, look.get("words", 3), vo.get("at", 0), vo.get("speed", 1)),
                               style={"fontSize": look.get("size", 0.042), "fontWeight": 800, "strokeWidth": 0.004,
                                      "maxWidth": 0.84, "textCase": "upper" if look.get("upper") else "original"})
            commands = [{"op": "styleTextRange", "clipId": c["id"], "start": a, "end": b,
                         "patch": {"color": look.get("color", "#ffe600")}}
                        for c in concat.tool("timeline_read", path=concat.project)["timeline"]["clips"]
                        if c["track"] == lane["createdId"] for a, b in marks(c["text"], look.get("highlight", []))]
            if commands:
                concat.edit(op="batch", commands=commands)

        concat.tool("project_save", path=concat.project)
        video = folder / f"{name}.mp4"
        job = concat.tool("export_start", path=concat.project, output=str(video))["job"]
        state = {"state": "running"}
        while state["state"] == "running":
            state = concat.tool("export_wait", job=job, timeoutSeconds=600)
        if state["state"] != "done":
            sys.exit(f"the export ended as {json.dumps(state)}")

    print(f"project   {folder / name}\nvideo     {video}  {end:.1f} s")
    if vo and silence > 1:
        print(f"note      the voice stops {silence:.1f} s before the picture does")
    review(video, end)


def review(video, seconds):
    if not shutil.which("ffmpeg"):
        return print("ffmpeg not found: no contact sheet, open the video to check it")
    sheet = video.with_suffix(".jpg")
    subprocess.run(["ffmpeg", "-v", "error", "-y", "-i", str(video), "-frames:v", "1", "-vf",
                    f"fps={24 / seconds:.5f}:round=up,scale=195:-2,tile=8x3:padding=2", str(sheet)], check=True)
    log = subprocess.run(["ffmpeg", "-hide_banner", "-i", str(video), "-af", "ebur128=framelog=quiet",
                          "-f", "null", "-"], capture_output=True, text=True, errors="replace").stderr
    level = re.findall(r"I:\s+(\S+) LUFS", log)
    print(f"sheet     {sheet}  24 frames, left to right, {seconds / 24:.2f} s apart")
    print(f"loudness  {level[-1]} LUFS (platforms play at about -14)" if level else "loudness  no sound")


def selftest():
    def word(text, start, end, speaker="DEV"):
        return {"text": text, "start": start, "end": end, "speaker": speaker}

    said = [word("I", 0, 0.1), word("added", 0.1, 0.4), word("hats.", 0.4, 0.8), word("Why?", 1, 1.4, "VIEWER"),
            word("Science,", 3, 3.5)]
    got = cues(said, 2, at=1, speed=2)
    assert [c["text"] for c in got] == ["I added", "hats", "Why?", "Science"], got
    assert got[0]["end"] == got[1]["start"] and all(c["start"] < c["end"] for c in got), got
    assert got[0]["start"] == 1 and round(got[2]["end"], 6) == 1.8, got
    assert marks("My HATS, my hats!", ["hats"]) == [(3, 8), (12, 17)]
    wide, tall = ({"video": {"width": w, "height": h}} for w, h in ((1920, 1080), (1080, 1920)))
    assert round(framed({}, wide, (1080, 1920), "fill"), 4) == 3.1605 and framed({}, tall, (1080, 1920), "fill") == 1
    first, last, stop = cut({"file": "a", "in": 1, "out": 2.99, "speed": 2}, {"duration": 9}, 0.5, 60)
    assert first == 1 and abs(stop * 60 - round(stop * 60)) < 1e-6 and last <= 2.99
    print("ok")


if __name__ == "__main__":
    if sys.argv[1:] == ["--selftest"]:
        selftest()
    elif len(sys.argv) == 2 and not sys.argv[1].startswith("-"):
        build(Path(sys.argv[1]))
    else:
        print(__doc__)
