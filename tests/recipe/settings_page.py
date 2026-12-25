"""Does the steps of a README that are done in the window of the BulletProof FTP Server.

    python settings_page.py PID SETTINGS README [HOST FINGERPRINT]

The README names the page ("In BulletProof FTP Server open Settings, Logging, Settings."), and says which box to check
or, in a table, what to enter. This script opens that page, does it, and saves. On the page Log Shipping it sends the
test event first, and stops if the collector does not take it. PID is the process of the server, and SETTINGS its
settings file. HOST is the collector, and FINGERPRINT that of its certificate. The token or the password comes from
HTTPS_SECRET.

The window gets messages, so nobody has to sit at the machine. A label has no window of its own, so a field is found by
its place, and GROUPS says which fields each group of a page has.
"""
import ctypes
import os
import pathlib
import re
import sys
import time
from ctypes import c_int, c_size_t, c_uint, c_uint32, c_uint64, c_void_p, wintypes

REPO = pathlib.Path(__file__).resolve().parents[2]
CHECK, EDIT, NUMBER, LIST = "TRzCheckBox", "TRzEdit", "TRzSpinEdit", "TRzComboBox"
# From the top down, and from the left to the right. What is chosen in "Send to" and "Sign in with" decides which fields are there.
GROUPS = {
    "Syslog": [{"Host": EDIT, "Port": NUMBER, "Transport": LIST, "Facility": NUMBER, "App name": EDIT, "Trust certificate": EDIT}],
    "Collector": [{"Send to": LIST, "Address": EDIT, "SHA-256 fingerprint": EDIT},
                  {"Send to": LIST, "Address": EDIT, "Path of the address": EDIT, "SHA-256 fingerprint": EDIT}],
    "Sign-in": [{"Token": EDIT}, {"Sign in with": LIST}, {"Sign in with": LIST, "User name": EDIT, "Password": EDIT}],
    "Where the Events Go": [{"Index": EDIT, "Source type": EDIT}, {"Format": LIST}],
}
# The check box that turns a log on, and what the settings file has then.
SWITCHES = {"Write a JSON Lines log file": ("LogOptions", "JsonLogging"),
            "Send the selected events to a syslog collector": ("LogSyslog", "Enabled"),
            "Send the log events to this collector": ("LogShip", "Enabled")}
WM_SETTEXT, WM_GETTEXT, WM_KEYDOWN, WM_KEYUP, WM_COMMAND, WM_LBUTTONDOWN, WM_LBUTTONUP = 0x0C, 0x0D, 0x100, 0x101, 0x111, 0x201, 0x202
BM_CLICK, CB_GETCOUNT, CB_GETLBTEXT, CB_SETCURSEL, CBN_SELCHANGE = 0xF5, 0x146, 0x148, 0x14E, 1
TVM_GETCOUNT, TVM_GETNEXTITEM, TVM_SELECTITEM, TVM_GETITEMW = 0x1105, 0x110A, 0x110B, 0x113E
ROOT, NEXT, CHILD, SELECTED = 0, 1, 4, 9


def steps(readme):
    """(the items of the tree that lead to the page, {field: value}), as this README has them."""
    text = (REPO / readme).read_text(encoding="utf-8")
    found = re.search(r"In BulletProof FTP Server open \**Settings(?:, | > )([^.*]+)\**\.(.*)", text, re.S)
    page, rest = found.groups() if found else ("", "")
    check = re.match(r" Check \*\*(.+?)\*\*, and save\.", rest)
    table = re.match(r"[^|]*\| Field \| Value \|\n\| --- \| --- \|\n((?:\|.*\|\n)+)", rest)
    if not check and not table:
        raise SystemExit("%s has no steps for the window of the server that this script can read" % readme)
    fields = {check.group(1): "Checked"} if check else dict(re.findall(r"^\| \*\*(.+?)\*\* \| (.+) \|$", table.group(1), re.M))
    return re.split(", | > ", page), fields


def entry(value, host, fingerprint, secret):
    """What to enter. A value in `backticks` is entered as it is, with the name of the real collector."""
    if value.startswith("`"):
        return re.sub(r"\b\w+\.example\.com\b", host, value.split("`")[1])
    found = {"The name or address of the collector": host, "The fingerprint from step": fingerprint,
             "The token from step": secret, "The password from step": secret}
    return next((real for start, real in found.items() if value.startswith(start)), value)


def is_on(settings, field):
    """Whether the settings file says that this log is on."""
    section, name = SWITCHES[field]
    try:
        text = pathlib.Path(settings).read_bytes().decode("latin-1")
    except OSError:  # the server is writing it
        return False
    return re.search(r"^\[%s\]\s*$(?:(?!^\[).)*^%s=1\s*$" % (section, name), text, re.M | re.S) is not None


def wait(check, seconds):
    """What check() returns as soon as it is something, or its last answer after that time."""
    end = time.monotonic() + seconds
    while True:
        found = check()
        if found or time.monotonic() > end:
            return found
        time.sleep(0.2)


class Window:
    """The main window of the server."""

    def __init__(self, pid):
        self.pid, self.user, self.kernel = pid, ctypes.WinDLL("user32"), ctypes.WinDLL("kernel32")
        self.callback = ctypes.WINFUNCTYPE(c_int, c_void_p, c_void_p)
        for function, result, given in (
                (self.user.EnumChildWindows, c_int, (c_void_p, self.callback, c_void_p)),
                (self.user.GetWindowThreadProcessId, c_uint, (c_void_p, c_void_p)),
                (self.user.GetClassNameW, c_int, (c_void_p, c_void_p, c_int)),
                (self.user.GetParent, c_void_p, (c_void_p,)),
                (self.user.GetDlgCtrlID, c_int, (c_void_p,)),
                (self.user.GetWindowLongW, c_int, (c_void_p, c_int)),
                (self.user.GetWindowRect, c_int, (c_void_p, c_void_p)),
                (self.user.IsWindowEnabled, c_int, (c_void_p,)),
                (self.user.PostMessageW, c_int, (c_void_p, c_uint, c_size_t, c_size_t)),
                (self.user.SendMessageTimeoutW, c_size_t, (c_void_p, c_uint, c_size_t, c_size_t, c_uint, c_uint, c_void_p)),
                (self.kernel.OpenProcess, c_void_p, (c_uint, c_int, c_uint)),
                (self.kernel.IsWow64Process, c_int, (c_void_p, c_void_p)),
                (self.kernel.VirtualAllocEx, c_void_p, (c_void_p, c_void_p, c_size_t, c_uint, c_uint)),
                (self.kernel.VirtualFreeEx, c_int, (c_void_p, c_void_p, c_size_t, c_uint)),
                (self.kernel.ReadProcessMemory, c_int, (c_void_p, c_void_p, c_void_p, c_size_t, c_void_p)),
                (self.kernel.WriteProcessMemory, c_int, (c_void_p, c_void_p, c_void_p, c_size_t, c_void_p))):
            function.restype, function.argtypes = result, given
        self.form = wait(lambda: next((window for window in self.windows() if self.kind(window) == "TFBPSMain"), None), 30)
        if not self.form:
            raise SystemExit("process %d has no main window of the server" % pid)

    def windows(self, parent=None):
        """Everything in a window, or the top windows of the process."""
        found = []
        self.user.EnumChildWindows(parent, self.callback(lambda window, _: found.append(window) or 1), None)
        return found if parent else [window for window in found if self.owner(window) == self.pid]

    def owner(self, window):
        pid = c_uint32()
        self.user.GetWindowThreadProcessId(window, ctypes.byref(pid))
        return pid.value

    def kind(self, window):
        name = ctypes.create_unicode_buffer(256)
        self.user.GetClassNameW(window, name, 256)
        return name.value

    def send(self, window, message, number=0, data=0):
        answer = c_size_t()
        if not self.user.SendMessageTimeoutW(window, message, number, data, 2, 20000, ctypes.byref(answer)):
            raise SystemExit("the window of the server does not answer")
        return answer.value

    def text(self, window, message=WM_GETTEXT, number=8192):
        text = ctypes.create_unicode_buffer(8192)
        self.send(window, message, number, ctypes.addressof(text))
        return text.value

    def write(self, window, text):
        text = ctypes.create_unicode_buffer(text)
        self.send(window, WM_SETTEXT, 0, ctypes.addressof(text))

    def place(self, window):
        """(top, left, bottom, right)"""
        found = wintypes.RECT()
        self.user.GetWindowRect(window, ctypes.byref(found))
        return found.top, found.left, found.bottom, found.right

    def is_visible(self, window):
        """Windows itself says no when the machine has no screen. So this reads the style of the window."""
        return self.user.GetWindowLongW(window, -16) & 0x10000000  # GWL_STYLE, WS_VISIBLE

    def is_shown(self, window):
        """Whether it is visible, and everything around it, up to the main window."""
        while window and window != self.form:
            if not self.is_visible(window):
                return False
            window = self.user.GetParent(window)
        return True

    def shown(self, kind, name=""):
        """The windows of this kind that are on the page now, and whose text begins with this name."""
        return [window for window in self.windows(self.form) if self.kind(window) == kind and self.is_shown(window)
                and self.text(window).replace("&", "").startswith(name)]

    def one(self, kind, name=""):
        found = self.shown(kind, name)
        if len(found) != 1:
            raise SystemExit("the page has %d of %s %s" % (len(found), kind, name))
        return found[0]

    def stop_at_a_message_box(self):
        """The server does nothing else until somebody answers it."""
        for window in self.windows():
            if self.kind(window) in ("#32770", "TMessageForm") and self.is_visible(window):
                texts = [self.text(part) for part in [window, *self.windows(window)]]
                raise SystemExit("the server shows a message box: %s" % " | ".join(text for text in texts if text))

    # The page

    def item_text(self, tree, item):
        """The text of an item. The tree writes it into the memory of its own process only."""
        process = self.kernel.OpenProcess(0x1038, 0, self.pid)  # query, and read, write and reserve memory
        is_32_bit = c_int()
        self.kernel.IsWow64Process(process, ctypes.byref(is_32_bit))
        address = c_uint32 if is_32_bit.value else c_uint64

        class Item(ctypes.Structure):
            _fields_ = [("mask", c_uint32), ("item", address), ("state", c_uint32), ("states", c_uint32), ("text", address),
                        ("size", c_int), ("image", c_int), ("selected", c_int), ("children", c_int), ("data", address)]
        memory = self.kernel.VirtualAllocEx(process, None, 4096, 0x3000, 4)
        text = ctypes.create_unicode_buffer(256)
        question = Item(mask=1, item=item, text=memory + 1024, size=256)  # TVIF_TEXT
        self.kernel.WriteProcessMemory(process, memory, ctypes.byref(question), ctypes.sizeof(question), None)
        self.send(tree, TVM_GETITEMW, 0, memory)
        self.kernel.ReadProcessMemory(process, memory + 1024, text, ctypes.sizeof(text), None)
        self.kernel.VirtualFreeEx(process, memory, 0, 0x8000)
        self.kernel.CloseHandle(c_void_p(process))
        return text.value

    def tree(self):
        """The tree of the settings, while it is shown and has its items."""
        return next((window for window in self.shown("TRzTreeView") if self.send(window, TVM_GETCOUNT)), None)

    def buttons(self):
        """The bar with the buttons."""
        self.stop_at_a_message_box()
        return next((window for window in self.shown("TRzToolbar") if self.user.GetParent(window) == self.form), None)

    def open_settings(self):
        """The button "Settings" is the second one. The buttons have no window of their own, so this clicks further and further to
        the right until the tree is there. The server takes connections before its window is complete, so this waits for the buttons."""
        bar = wait(self.buttons, 60)
        if not bar:
            raise SystemExit("the window of the server has no buttons")
        top, _, bottom, _ = self.place(bar)
        height = bottom - top
        for quarters in 5, 1, 2, 3, 4, 6, 7, 8:
            self.click(bar, height * quarters // 4, height // 2)
            tree = wait(self.tree, 3)
            if tree:
                return tree
        raise SystemExit("no button opened the settings")

    def open(self, page):
        tree = self.tree() or self.open_settings()
        item = 0
        for name in page:
            item, names = self.send(tree, TVM_GETNEXTITEM, CHILD if item else ROOT, item), []
            while item and names[-1:] != [name]:
                names.append(self.item_text(tree, item))
                item = item if names[-1] == name else self.send(tree, TVM_GETNEXTITEM, NEXT, item)
            if not item:
                raise SystemExit("the tree has no %s, only %s" % (name, ", ".join(names)))
            self.send(tree, TVM_SELECTITEM, SELECTED, item)

    def field(self, name):
        """(the box of this field, its kind)"""
        for group, layouts in GROUPS.items():
            for window in self.shown("TRzGroupBox", group):
                inside = [box for box in self.windows(window) if self.kind(box) in (EDIT, NUMBER, LIST) and self.is_shown(box)]
                inside.sort(key=lambda box: (self.place(self.user.GetParent(box))[0], self.place(box)[1]))
                kinds = [self.kind(box) for box in inside]
                layout = next((layout for layout in layouts if list(layout.values()) == kinds), None)
                if not layout:
                    raise SystemExit("the group %s has other fields than this script knows: %s" % (group, ", ".join(kinds)))
                if name in layout:
                    return inside[list(layout).index(name)], layout[name]
        raise SystemExit("the page has no field %s" % name)

    def enter(self, name, value, hidden):
        box, kind = self.field(name)
        if not self.user.IsWindowEnabled(box):
            raise SystemExit("%s is grey" % name)
        if kind == LIST:
            items = [self.text(box, CB_GETLBTEXT, number) for number in range(self.send(box, CB_GETCOUNT))]
            if value not in items:
                raise SystemExit("%s has no %s, only %s" % (name, value, ", ".join(items)))
            self.send(box, CB_SETCURSEL, items.index(value))
            self.send(self.user.GetParent(box), WM_COMMAND, CBN_SELCHANGE << 16 | self.user.GetDlgCtrlID(box) & 0xFFFF, box)
        else:
            self.write(box, value)
            if not hidden and self.text(box) != value:  # Windows gives nobody the text of a hidden box
                raise SystemExit("%s has %s now, and not %s" % (name, self.text(box), value))

    # Buttons and check boxes. Without a screen some do not take a click, so there are other ways too.

    def click(self, window, x=8, y=8):
        for message, button in (WM_LBUTTONDOWN, 1), (WM_LBUTTONUP, 0):
            self.user.PostMessageW(window, message, button, y << 16 | x)

    def space(self, window):
        for message, key in (WM_KEYDOWN, 0x00390001), (WM_KEYUP, 0xC0390001):
            self.user.PostMessageW(window, message, 0x20, key)

    def ways(self, window):
        return [("a click", lambda: self.click(window)), ("the space bar", lambda: self.space(window)),
                ("BM_CLICK", lambda: self.user.PostMessageW(window, BM_CLICK, 0, 0)),
                ("WM_COMMAND", lambda: self.user.PostMessageW(self.user.GetParent(window), WM_COMMAND, self.user.GetDlgCtrlID(window) & 0xFFFF, window))]

    def press(self, name, done):
        """Presses this button until done() says yes, and returns the way that worked."""
        button = self.one("TRzButton", name)
        for way, press in self.ways(button):
            press()
            if wait(done, 6):
                return way
            self.stop_at_a_message_box()
        return None

    def send_a_test_event(self):
        """Returns what the page says about it."""
        said = self.one("TRzMemo")
        self.write(said, "")  # the same words twice are two answers
        if not self.press("Send a Test Event", lambda: self.text(said)):
            raise SystemExit("Send a Test Event did nothing")
        wait(lambda: not self.text(said).startswith("Sending a test event"), 90)
        if " has taken the test event." not in self.text(said):
            raise SystemExit(self.text(said))
        return self.text(said).strip()


def follow(window, settings, readme, host=None, fingerprint=None, secret=None):
    """The steps of the README. Nobody can see from outside whether a box is checked, and a Save stays on its page. So the settings
    file has to say that the log is on, and must not say so before. If it does not, the box did not take a click, and all is done again
    with the next way. Should the box have taken it, and only the Save did not work, it is off again now, and on after the way that follows."""
    page, fields = steps(readme)
    switch = next(name for name in fields if name in SWITCHES)
    if is_on(settings, switch):
        raise SystemExit("%s: this was on before, so a Save would prove nothing" % switch)
    for number in range(4):
        window.open(page)
        if is_on(settings, switch):  # the last Save only took long, and one more click would turn the log off
            print("saved")
            return
        if not wait(lambda: window.shown(CHECK, switch), 10):
            raise SystemExit("Settings, %s has no box %s" % (", ".join(page), switch))
        for name, value in fields.items():
            if value.startswith("Checked"):
                way, press = window.ways(window.one(CHECK, name))[number]
                press()
                print("%s: checked, with %s" % (name, way))
            elif value.startswith("Not checked"):
                window.one(CHECK, name)
            else:
                hidden = value.startswith(("The token", "The password"))
                window.enter(name, entry(value, host, fingerprint, secret), hidden)
                print("%s: %s" % (name, "******" if hidden else entry(value, host, fingerprint, secret)))
        if page[-1] == "Log Shipping":
            print(window.send_a_test_event())
        way = window.press("Save", lambda: is_on(settings, switch))
        if way:
            print("saved, with", way)
            return
    raise SystemExit("the log is not on after the Save")


if __name__ == "__main__":
    if len(sys.argv) not in (4, 6):
        sys.exit(__doc__)
    follow(Window(int(sys.argv[1])), *sys.argv[2:], secret=os.environ.get("HTTPS_SECRET"))
