"""Runs tests/recipe/settings_page.py with a guide for a box that the current build has, and keeps a picture of the page.

    python window.py PID SETTINGS GUIDE"""
import pathlib
import sys

from PIL import ImageGrab

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tests" / "recipe"))
import settings_page  # noqa: E402

settings_page.SWITCHES = {"Logging to Screen is Active": ("LogOptions", "LoggingToScreen"),
                          "Logging to File is Active": ("LogOptions", "LoggingToFile")}
pid, settings, guide = sys.argv[1:]
pictures = pathlib.Path(r"C:\recipe\pictures")
pictures.mkdir(exist_ok=True)
press = settings_page.Window.press


def press_with_a_picture(self, name, done):
    ImageGrab.grab().save(pictures / ("%s-%s.png" % (pathlib.Path(guide).stem, name)))
    return press(self, name, done)


settings_page.Window.press = press_with_a_picture
switch = next(iter(settings_page.steps(guide)[1]))
print("%s, before: %s" % (switch, settings_page.is_on(settings, switch)))
try:
    settings_page.follow(settings_page.Window(int(pid)), settings, guide)
finally:
    ImageGrab.grab().save(pictures / ("%s-after.png" % pathlib.Path(guide).stem))
print("%s, after: %s" % (switch, settings_page.is_on(settings, switch)))
