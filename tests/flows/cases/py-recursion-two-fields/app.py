import os

from flask import Flask, request

app = Flask(__name__)


class Node:
    left = None
    right = None


def depth(node):
    if not node:
        return 0
    return 1 + max(depth(node.left), depth(node.right))


@app.route("/print")
def show():
    tree = Node()
    tree.file = request.args.get("file")
    depth(tree)
    os.system("lp " + tree.file)
    return "ok"
