import os
from flask import request
from pyramid.decorator import reify


class Cmd:
    @reify
    def line(self):
        return "echo " + self.raw

    def run(self):
        os.system(self.line)


def handler():
    c = Cmd()
    c.raw = request.args.get("c")
    c.run()
