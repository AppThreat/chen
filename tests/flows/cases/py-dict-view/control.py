import os
from flask import request


class Ctl:
    def run_attr(self):
        os.system(self.cmd)

    def run_vars(self):
        os.system(vars(self)["cmd"])


def plain():
    job = Ctl()
    job.cmd = request.args.get("c")
    job.run_attr()


def through_vars():
    job = Ctl()
    job.cmd = request.args.get("c")
    job.run_vars()
