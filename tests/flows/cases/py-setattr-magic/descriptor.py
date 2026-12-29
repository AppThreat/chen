import os
from flask import request


class Raw:
    def __set__(self, obj, value):
        obj._raw = value


class Task:
    cmd = Raw()

    def run(self):
        os.system(self._raw)


def handler():
    t = Task()
    t.cmd = request.args.get("c")
    t.run()
