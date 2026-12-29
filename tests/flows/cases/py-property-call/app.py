import os
from flask import request


class Old:
    def _get_cmd(self):
        return "echo " + self._cmd

    cmd = property(_get_cmd)

    def run(self):
        os.system(self.cmd)


def handler():
    o = Old()
    o._cmd = request.args.get("c")
    o.run()
