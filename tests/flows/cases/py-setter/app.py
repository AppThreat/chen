import os
from flask import request


class Host:
    @property
    def host(self):
        return self._host

    @host.setter
    def host(self, value):
        self._host = value

    def ping(self):
        os.system("ping " + self._host)


def handler():
    h = Host()
    h.host = request.args.get("h")
    h.ping()
