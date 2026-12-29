import os
from django.core.cache import cache
from flask import request


def statement():
    cache.set("cmd", request.args.get("c"))
    os.system(cache.get("cmd"))
