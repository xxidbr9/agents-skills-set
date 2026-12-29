"""US posting slots in the developer's own time. Python 3.9+, standard library only.

python slots.py "2027-01-05 19:30" "2027-01-09 10:00"     US Eastern to this computer's time zone
python slots.py "2027-01-05 17:00" --us PT                US Pacific (also CT, MT)
python slots.py "2027-01-05 19:30" --to Asia/Jakarta      on a cloud computer: name the zone
"""
import argparse
import sys
from datetime import datetime, timedelta, timezone

WINTER = {"ET": -5, "CT": -6, "MT": -7, "PT": -8}
REPLY = timedelta(minutes=45)


def us(wall, zone="ET"):
    """Attach the UTC offset to a US wall clock time.

    The rule is computed because Python on Windows ships without time zone data.
    """
    start = datetime(wall.year, 3, 8, 2)  # second Sunday of March, 2 AM
    start += timedelta(days=(6 - start.weekday()) % 7)
    end = datetime(wall.year, 11, 1, 2)  # first Sunday of November, 2 AM
    end += timedelta(days=(6 - end.weekday()) % 7)
    return wall.replace(tzinfo=timezone(timedelta(hours=WINTER[zone] + (start <= wall < end))))


def line(wall, zone, to, awake, now):
    there = us(wall, zone)
    here = there.astimezone(to)
    done = here + REPLY
    offset = here.strftime("%z")
    text = (f"{here:%a %d %b %Y %H:%M} (UTC{offset[:3]}:{offset[3:]}), reply until {done:%H:%M}"
            f"  =  {there:%a %d %b %I:%M %p} {zone}")
    if here <= now:
        text += "  ! already past"
    if not (awake[0] <= f"{here:%H:%M}" and f"{done:%H:%M}" <= awake[1] and done.date() == here.date()):
        text += f"  ! outside {awake[0]} to {awake[1]}"
    return text


def selftest():
    wib = timezone(timedelta(hours=7))
    here = lambda *a, z="ET": us(datetime(*a), z).astimezone(wib).strftime("%a %d %H:%M")
    assert here(2027, 1, 5, 19, 30) == "Wed 06 07:30"  # winter: 12 hours ahead, next day
    assert here(2027, 7, 6, 19, 30) == "Wed 07 06:30"  # summer: 11 hours ahead
    assert here(2027, 1, 9, 10) == "Sat 09 22:00"
    assert here(2027, 1, 5, 17, z="PT") == "Wed 06 08:00"
    offset = lambda *a: us(datetime(*a)).utcoffset() / timedelta(hours=1)
    assert [offset(2027, 3, 14, 1), offset(2027, 3, 14, 3)] == [-5, -4]
    assert [offset(2027, 11, 7, 0), offset(2027, 11, 7, 2)] == [-4, -5]
    now, day = datetime(2027, 1, 1, tzinfo=wib), ("06:00", "23:00")
    assert "!" not in line(datetime(2027, 1, 5, 19, 30), "ET", wib, day, now)
    assert "outside" in line(datetime(2027, 1, 5, 15), "ET", wib, day, now)  # 03:00 in WIB
    assert "outside" in line(datetime(2027, 1, 5, 11, 30), "ET", wib, day, now)  # ends after midnight
    assert "past" in line(datetime(2026, 12, 30, 19, 30), "ET", wib, day, now)
    print("ok")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("slots", nargs="*", help='US times such as "2027-01-05 19:30"')
    p.add_argument("--us", choices=WINTER, default="ET", help="US zone of the slots, default ET")
    p.add_argument("--to", help="zone of the developer, default this computer's")
    p.add_argument("--awake", default="06:00-23:00", help="when the developer can reply, default 06:00-23:00")
    p.add_argument("--selftest", action="store_true")
    a = p.parse_args()
    if a.selftest:
        return selftest()
    if not a.slots:
        p.error("give at least one slot")
    to = None
    if a.to:
        try:
            from zoneinfo import ZoneInfo
            to = ZoneInfo(a.to)
        except Exception:
            sys.exit(f"No time zone '{a.to}' here. On the developer's own computer leave out --to. "
                     "Otherwise check the name, or run: pip install tzdata")
    try:
        awake = tuple(f"{datetime.strptime(t.strip(), '%H:%M'):%H:%M}" for t in a.awake.split("-"))
        if len(awake) != 2 or awake[0] >= awake[1]:
            raise ValueError
    except ValueError:
        sys.exit(f"--awake needs two times on one day, such as 06:00-23:00, not '{a.awake}'")
    try:
        slots = sorted(datetime.strptime(s, "%Y-%m-%d %H:%M") for s in a.slots)
    except ValueError as e:
        sys.exit(f'Slots look like "2027-01-05 19:30" ({e})')
    now = datetime.now(timezone.utc)
    for s in slots:
        print(line(s, a.us, to, awake, now))


if __name__ == "__main__":
    main()
