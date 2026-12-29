import os

from flask import Flask, request

app = Flask(__name__)


@app.route("/strip")
def strip():
    name = str.strip(request.args.get("name"))
    command = str.strip(" ls ")
    os.system(command)
    return name


@app.route("/keys")
def keys():
    names = dict.fromkeys(request.args.get("names"))
    commands = dict.fromkeys(["ls"])
    os.system(commands)
    return names


@app.route("/own")
def own():
    command = str.strip(request.args.get("command"))
    os.system(command)
    return "ok"


@app.route("/append")
def append():
    commands = []
    list.append(commands, request.args.get("command"))
    os.system(commands[0])
    return "ok"
