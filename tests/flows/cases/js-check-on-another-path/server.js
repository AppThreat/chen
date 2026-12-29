import { exec } from 'node:child_process';
import express from 'express';

const app = express();
const PROGRAMS = ['ls', 'du'];

app.get('/filter', (req, res) => {
  const names = req.query.names.split(',');
  const listings = names.filter((name) => name.startsWith('ls'));
  exec(listings[0]);
  res.send('ok');
});

app.get('/sort', (req, res) => {
  const names = req.query.names.split(',');
  names.sort((a, b) => a.localeCompare(b));
  exec(names[0]);
  res.send('ok');
});

app.get('/some', (req, res) => {
  const names = req.query.names.split(',');
  if (names.some((name) => name.length > 40)) {
    console.log('a long name');
  }
  exec(names[0]);
  res.send('ok');
});

app.get('/slice', (req, res) => {
  const name = req.query.name;
  const colon = name.indexOf(':');
  exec(name.slice(colon + 1));
  res.send('ok');
});

app.get('/number', (req, res) => {
  let id = req.query.id;
  if (req.query.numeric) {
    id = parseInt(id, 10);
  }
  exec(`kill ${id}`);
  res.send('ok');
});

app.get('/length', (req, res) => {
  const names = req.query.names.split(',');
  const given = names.filter((name) => name.length > 0);
  exec(given[0]);
  res.send('ok');
});

app.get('/listed', (req, res) => {
  const names = req.query.names.split(',');
  const allowed = names.filter((name) => PROGRAMS.includes(name));
  exec(allowed[0]);
  res.send('ok');
});

app.listen(3000);
