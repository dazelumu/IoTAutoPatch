import sys
import types

for name, attrs in {
    "fcntl": {"LOCK_EX": 2, "LOCK_NB": 4, "LOCK_SH": 1, "LOCK_UN": 8},
    "termios": {"TCSANOW": 0},
    "pwd": {"getpwuid": lambda uid: None},
    "grp": {"getgrgid": lambda gid: None},
}.items():
    module = types.ModuleType(name)
    for key, value in attrs.items():
        setattr(module, key, value)
    sys.modules.setdefault(name, module)
