import os
from flask import request


class Prefixed:
    def __setattr__(self, key, value):
        object.__setattr__(self, "_" + key, value)

    def run(self):
        os.system(self._cmd)


def handler():
    p = Prefixed()
    p.cmd = request.args.get("c")
    p.run()
