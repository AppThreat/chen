const { exec } = require('child_process');
const express = require('express');
const app = express();

class Trees {
  depth(node) {
    return node ? 1 + this.depth(node.left) + this.depth(node.right) : 0;
  }
}

function named(node) {
  if (!node) return 0;
  const { left, right } = node;
  return 1 + named(left) + named(right);
}

function listed(node) {
  if (!node) return 0;
  return 1 + listed(node.children[0]) + listed(node.children[1]);
}

function odd(node) {
  if (!node) return 0;
  return even(node.left) + even(node.right);
}

function even(node) {
  if (!node) return 0;
  return odd(node.left) + odd(node.right);
}

function same(one, other) {
  if (!one || !other) return one === other;
  return same(one.left, other.left) && same(one.right, other.right);
}

app.get('/method', (req, res) => {
  const tree = { file: req.query.file, name: 'a', left: null, right: null };
  new Trees().depth(tree);
  exec('lp ' + tree.file);
  exec('lp ' + tree.name);
});

app.get('/named', (req, res) => {
  const tree = { file: req.query.file, name: 'a', left: null, right: null };
  named(tree);
  exec('lp ' + tree.file);
  exec('lp ' + tree.name);
});

app.get('/listed', (req, res) => {
  const tree = { file: req.query.file, name: 'a', children: [] };
  listed(tree);
  exec('lp ' + tree.file);
  exec('lp ' + tree.name);
});

app.get('/odd', (req, res) => {
  const tree = { file: req.query.file, name: 'a', left: null, right: null };
  odd(tree);
  exec('lp ' + tree.file);
  exec('lp ' + tree.name);
});

app.get('/same', (req, res) => {
  const tree = { file: req.query.file, name: 'a', left: null, right: null };
  same(tree, { left: null, right: null });
  exec('lp ' + tree.file);
  exec('lp ' + tree.name);
});

function fill(node, t) {
  if (!node.left) return;
  node.left.p = t;
  fill(node.left, t);
}

app.get('/fill', (req, res) => {
  const tree = { t: req.query.t, left: { left: { left: {} } } };
  fill(tree, tree.t);
  exec(tree.left.left.left.p);
});
