"""Plays keys in a terminal of its own and prints the exit code and what the terminal showed, as JSON.

terminal.py STEPS CHANGES FOLDER PROGRAM [ARGUMENT...]

STEPS is a JSON list of [text, keys]: wait until `text` appears after the previous step, then type
`keys`. An empty text does not wait. CHANGES holds environment variables to set, or to remove when
null. A program that still runs 20 seconds after the last step is stopped, with exit code -9.
"""

import json
import os
import re
import subprocess
import sys
import threading
import time


class UnixTerminal:
    def __init__(self, arguments, environment, folder):
        import pty

        self.process, self.file = pty.fork()
        if self.process == 0:
            if folder:
                os.chdir(folder)
            os.execve(arguments[0], arguments, environment)

    def type(self, keys):
        os.write(self.file, keys.encode())

    def read(self):
        try:
            return os.read(self.file, 65536)
        except OSError:
            return b""

    def ended(self):
        return False  # The read above ends with the program.

    def close(self):
        pass

    def stop(self):
        import signal

        os.kill(self.process, signal.SIGKILL)

    def code(self):
        return os.waitstatus_to_exitcode(os.waitpid(self.process, 0)[1])


class WindowsTerminal:
    """A pseudo console: https://learn.microsoft.com/windows/console/creating-a-pseudoconsole-session"""

    def __init__(self, arguments, environment, folder):
        import ctypes
        import msvcrt
        from ctypes import wintypes as w

        class Startup(ctypes.Structure):
            _fields_ = [
                ("cb", w.DWORD), ("reserved", w.LPWSTR), ("desktop", w.LPWSTR), ("title", w.LPWSTR),
                ("x", w.DWORD), ("y", w.DWORD), ("width", w.DWORD), ("height", w.DWORD),
                ("columns", w.DWORD), ("rows", w.DWORD), ("fill", w.DWORD), ("flags", w.DWORD),
                ("show", w.WORD), ("size2", w.WORD), ("reserved2", ctypes.c_void_p),
                ("input", w.HANDLE), ("output", w.HANDLE), ("error", w.HANDLE),
                ("attributes", ctypes.c_void_p),
            ]  # fmt: skip

        class Process(ctypes.Structure):
            _fields_ = [("process", w.HANDLE), ("thread", w.HANDLE), ("id", w.DWORD), ("tid", w.DWORD)]

        pointer, handle, size = ctypes.POINTER, w.HANDLE, ctypes.c_size_t
        self.api = api = ctypes.WinDLL("kernel32", use_last_error=True)
        api.CreatePipe.argtypes = [pointer(handle), pointer(handle), ctypes.c_void_p, w.DWORD]
        api.CreatePseudoConsole.argtypes = [w._COORD, handle, handle, w.DWORD, pointer(handle)]
        api.CreatePseudoConsole.restype = ctypes.c_long
        api.ClosePseudoConsole.argtypes = [handle]
        api.ClosePseudoConsole.restype = None
        api.InitializeProcThreadAttributeList.argtypes = [ctypes.c_void_p, w.DWORD, w.DWORD, pointer(size)]
        api.UpdateProcThreadAttribute.argtypes = [
            ctypes.c_void_p, w.DWORD, size, ctypes.c_void_p, size, ctypes.c_void_p, ctypes.c_void_p,
        ]  # fmt: skip
        api.CreateProcessW.argtypes = [
            w.LPCWSTR, w.LPWSTR, ctypes.c_void_p, ctypes.c_void_p, w.BOOL, w.DWORD, ctypes.c_void_p,
            w.LPCWSTR, ctypes.c_void_p, pointer(Process),
        ]  # fmt: skip
        api.SetConsoleCtrlHandler.argtypes = [ctypes.c_void_p, w.BOOL]
        api.WaitForSingleObject.argtypes = [handle, w.DWORD]
        api.GetExitCodeProcess.argtypes = [handle, pointer(w.DWORD)]
        api.TerminateProcess.argtypes = [handle, w.UINT]
        api.CloseHandle.argtypes = [handle]

        def check(done):
            if not done:
                raise ctypes.WinError(ctypes.get_last_error())

        ends = [handle() for _ in range(4)]
        check(api.CreatePipe(ends[0], ends[1], None, 0))
        check(api.CreatePipe(ends[2], ends[3], None, 0))
        self.console = handle()
        # Wide enough that no line of the program wraps.
        result = api.CreatePseudoConsole(w._COORD(4000, 300), ends[0], ends[3], 0, self.console)
        if result < 0:
            raise OSError(f"CreatePseudoConsole: {result & 0xFFFFFFFF:#x}")
        api.CloseHandle(ends[0])
        api.CloseHandle(ends[3])
        startup = Startup()
        startup.cb = ctypes.sizeof(startup)
        startup.flags = 0x100  # STARTF_USESTDHANDLES, without handles: keep those of this script out.
        needed = size()
        api.InitializeProcThreadAttributeList(None, 1, 0, needed)
        attributes = ctypes.create_string_buffer(needed.value)
        check(api.InitializeProcThreadAttributeList(attributes, 1, 0, needed))
        check(api.UpdateProcThreadAttribute(attributes, 0, 0x20016, self.console, ctypes.sizeof(handle), None, None))
        startup.attributes = ctypes.cast(attributes, ctypes.c_void_p)
        block = "".join(f"{name}={value}\0" for name, value in sorted(environment.items())) + "\0"
        block = ctypes.create_unicode_buffer(block, len(block))
        # A program inherits "ignore Ctrl+C" from the one that starts it.
        check(api.SetConsoleCtrlHandler(None, False))
        child = Process()
        line = ctypes.create_unicode_buffer(subprocess.list2cmdline(arguments))
        extended_with_unicode_environment = 0x80000 | 0x400
        check(api.CreateProcessW(
            None, line, None, None, False, extended_with_unicode_environment, block, folder or None,
            ctypes.byref(startup), child,
        ))  # fmt: skip
        api.CloseHandle(child.thread)
        self.process = child.process
        self.input = msvcrt.open_osfhandle(ends[1].value, 0)
        self.output = msvcrt.open_osfhandle(ends[2].value, os.O_RDONLY)
        self.dword = w.DWORD

    def type(self, keys):
        # The Enter key sends a carriage return, and Ctrl+Z ends the input where Ctrl+D does elsewhere.
        os.write(self.input, keys.replace("\n", "\r").replace("\x04", "\x1a\r").encode())

    def read(self):
        try:
            return os.read(self.output, 65536)
        except OSError:
            return b""

    def ended(self):
        return self.api.WaitForSingleObject(self.process, 0) == 0

    def close(self):
        self.api.ClosePseudoConsole(self.console)

    def stop(self):
        self.api.TerminateProcess(self.process, 0xFFFFFFF7)

    def code(self):
        self.api.WaitForSingleObject(self.process, 0xFFFFFFFF)
        code = self.dword()
        self.api.GetExitCodeProcess(self.process, code)
        return code.value if code.value < 1 << 31 else code.value - (1 << 32)


def plain(log):
    """What the terminal showed, without the sequences that a pseudo console adds."""
    text = bytes(log).decode("utf-8", "replace")
    if os.name == "nt":
        text = re.sub(r"\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)", "", text)  # title
        text = re.sub(r"\x1b\[(\d*)C", lambda m: " " * int(m[1] or 1), text)  # spaces
        text = re.sub(r"\x1b\[\d+;\d+H", "\n", text)
        text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", text)
    return text.replace("\r\n", "\n")


def play(steps, changes, folder, arguments):
    environment = {k: v for k, v in {**os.environ, **changes}.items() if v is not None}
    terminal = (WindowsTerminal if os.name == "nt" else UnixTerminal)(arguments, environment, folder)
    log, done = bytearray(), threading.Event()

    def collect():
        while data := terminal.read():
            log.extend(data)
        done.set()

    threading.Thread(target=collect, daemon=True).start()
    seen = 0

    def wait(text):
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            if text and text in plain(log)[seen:]:
                return "shown"
            if done.is_set() or terminal.ended():
                return "shown" if text and text in plain(log)[seen:] else "ended"
            time.sleep(0.02)
        return "silent"

    for text, keys in steps:
        if text and wait(text) != "shown":
            terminal.stop()
            terminal.code()
            sys.exit(f"No {text!r} after:\n{plain(log)}")
        if text:
            seen = plain(log).index(text, seen) + len(text)
        terminal.type(keys)
    if wait("") == "silent":
        terminal.stop()
    code = terminal.code()
    terminal.close()
    done.wait(10)
    return [code, plain(log)]


if __name__ == "__main__":
    steps, changes, folder, *arguments = sys.argv[1:]
    json.dump(play(json.loads(steps), json.loads(changes), folder, arguments), sys.stdout)
