import os
from flask import request
from checks import clean


def handler():
    x = request.args.get("c")
    if request.args.get("n"):
        x = clean(x)
    os.system(x)
