import json
import os
from flask import request


class Job:
    def to_json(self):
        return json.dumps(self.__dict__)

    def to_dict(self):
        return self.__dict__

    def run_all(self):
        for key, value in self.__dict__.items():
            os.system(value)

    def run_one(self):
        os.system(self.__dict__["cmd"])


def dumps_view():
    job = Job()
    job.cmd = request.args.get("c")
    os.system(job.to_json())


def returned_view():
    job = Job()
    job.cmd = request.args.get("c")
    os.system(job.to_dict()["cmd"])


def iterated_view():
    job = Job()
    job.cmd = request.args.get("c")
    job.run_all()


def indexed_view():
    job = Job()
    job.cmd = request.args.get("c")
    job.run_one()
