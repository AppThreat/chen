import os
from django.core.cache import cache
from flask import request


def result_bound():
    added = cache.add("cmd", request.args.get("c"))
    os.system(cache.get("cmd"))


def result_tested():
    if cache.add("job", request.args.get("j")):
        pass
    os.system(cache.get("job"))
