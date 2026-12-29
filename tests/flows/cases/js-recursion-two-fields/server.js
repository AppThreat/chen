const { exec } = require('child_process');
const express = require('express');
const app = express();

function depth(node) {
  if (!node) return 0;
  return 1 + Math.max(depth(node.left), depth(node.right));
}

app.get('/print', (req, res) => {
  const tree = { file: req.query.file, left: null, right: null };
  depth(tree);
  exec('lp ' + tree.file);
  res.end();
});
